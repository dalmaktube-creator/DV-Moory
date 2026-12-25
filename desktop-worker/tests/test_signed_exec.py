import contextlib,io,json,os,sqlite3,sys,tempfile,time,unittest,uuid
from pathlib import Path
from unittest.mock import Mock,patch
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.exceptions import InvalidSignature
BASE=Path(__file__).resolve().parents[1]/'source'
sys.path.insert(0,str(BASE/'src'));sys.path.insert(0,str(BASE/'lab-worker'))
import signed_exec
from moory.lab_protocol import decode_job,ProtocolError

class SignedExecution(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
  p=cls.key.public_key().public_numbers();cls.public={'algorithm':'RSA3072-PKCS1v15-SHA256','n':format(p.n,'x'),'e':p.e}
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.db=sqlite3.connect(Path(self.tmp.name)/'receipts.sqlite');self.recipient=uuid.uuid4().hex
 def tearDown(self):self.db.close();self.tmp.cleanup()
 def signed(self,data):
  payload=json.dumps(data,ensure_ascii=False,separators=(',',':'));sig=self.key.sign(signed_exec.DOMAIN+payload.encode(),padding.PKCS1v15(),hashes.SHA256()).hex()
  return {'id':uuid.uuid4().hex,'action':'exec_signed','payload':payload,'signature':sig}
 def request(self,**override):
  now=int(time.time());data={'version':1,'id':uuid.uuid4().hex,'recipient':self.recipient,'issued':now,'expires':now+300,'argv':[sys.executable,'-c','print(42)'],'cwd':self.tmp.name,'timeout':10};data.update(override)
  if data['version']==2:
   data.setdefault('stdin','');data.setdefault('env',{})
  return self.signed(data)
 def test_real_process_and_durable_no_repeat(self):
  job=self.request();a=signed_exec.execute(self.db,job,self.public,self.recipient);self.assertTrue(a['ok']);self.assertEqual(a['data']['exit_code'],0);self.assertIn('42',a['data']['output'])
  self.db.close();self.db=sqlite3.connect(Path(self.tmp.name)/'receipts.sqlite');mock=Mock(side_effect=AssertionError('must not reexecute'))
  b=signed_exec.execute(self.db,job,self.public,self.recipient,runner=mock);self.assertEqual(a,b);mock.assert_not_called()
 def test_invalid_signature_recipient_expiry_and_fields(self):
  job=self.request();job['signature']='00'*384
  with self.assertRaises(signed_exec.SignedExecError):signed_exec.execute(self.db,job,self.public,self.recipient)
  with self.assertRaises(signed_exec.SignedExecError):signed_exec.execute(self.db,self.request(recipient=uuid.uuid4().hex),self.public,self.recipient)
  now=int(time.time())
  with self.assertRaises(signed_exec.SignedExecError):signed_exec.execute(self.db,self.request(issued=now-300,expires=now-100),self.public,self.recipient)
  with self.assertRaises(signed_exec.SignedExecError):signed_exec.execute(self.db,self.request(timeout=999),self.public,self.recipient)
  self.assertEqual(self.db.execute("SELECT COUNT(*) FROM sqlite_master WHERE name='signed_receipts'").fetchone()[0],0)
 def test_started_receipt_is_not_reexecuted_after_crash(self):
  job=self.request();obj=signed_exec.validate(job['payload'],job['signature'],self.public,self.recipient)
  import hashlib
  self.db.execute('CREATE TABLE signed_receipts(id TEXT PRIMARY KEY,digest TEXT,state TEXT,result TEXT,expires INTEGER)')
  self.db.execute('INSERT INTO signed_receipts VALUES(?,?,?,?,?)',(obj['id'],hashlib.sha256(job['payload'].encode()).hexdigest(),'running',None,obj['expires']));self.db.commit()
  r=Mock(side_effect=AssertionError('must not execute'));out=signed_exec.execute(self.db,job,self.public,self.recipient,runner=r);self.assertFalse(out['ok']);self.assertIn('unknown',out['error']);r.assert_not_called()
 def test_reused_id_with_different_request_rejected(self):
  job=self.request();obj=json.loads(job['payload']);r=Mock(return_value={'exit_code':0,'output':'','timed_out':False,'truncated':False})
  signed_exec.execute(self.db,job,self.public,self.recipient,runner=r)
  other=self.request(id=obj['id'],argv=[sys.executable,'-c','print(99)'])
  with self.assertRaises(signed_exec.SignedExecError):signed_exec.execute(self.db,other,self.public,self.recipient,runner=r)
  self.assertEqual(r.call_count,1)
 def test_timeout_and_output_bound(self):
  a=signed_exec.execute(self.db,self.request(argv=[sys.executable,'-c','import time; time.sleep(5)'],timeout=1),self.public,self.recipient)
  self.assertTrue(a['ok']);self.assertTrue(a['data']['timed_out'])
  a=signed_exec.execute(self.db,self.request(argv=[sys.executable,'-c','print("x"*150000)']),self.public,self.recipient)
  self.assertTrue(a['data']['truncated']);self.assertEqual(len(a['data']['output'].encode()),100000)
 def test_output_is_streamed_before_process_finishes(self):
  observed=[]
  result=signed_exec.run_process([sys.executable,'-u','-c','import time; print("LIVE",flush=True); time.sleep(1.5)'],self.tmp.name,5,on_output=lambda text:observed.append((time.monotonic(),text)))
  finished=time.monotonic()
  self.assertEqual(result['exit_code'],0);self.assertTrue(any('LIVE' in t for _,t in observed));self.assertGreater(finished-observed[0][0],0.5)
 def test_v2_stdin_and_env_reach_process(self):
  script='import os,sys;data=sys.stdin.read();print(os.environ["MOORY_TEST_VALUE"]);print(repr(data))'
  stdin='{"argv":["not","a","header"]}\nline2 "quoted" \u0633\u0644\u0627\u0645\n'
  job=self.request(version=2,argv=[sys.executable,'-c',script],stdin=stdin,env={'MOORY_TEST_VALUE':'v2-env-value'})
  a=signed_exec.execute(self.db,job,self.public,self.recipient)
  self.assertTrue(a['ok'],a);self.assertEqual(a['data']['exit_code'],0)
  self.assertIn('v2-env-value',a['data']['output']);self.assertIn(repr(stdin),a['data']['output'])
 def test_v2_large_stdin_and_output_do_not_deadlock(self):
  script='import sys;data=sys.stdin.read();sys.stdout.write(str(len(data))+":"+"x"*50000)'
  # One job must carry a whole patch: 400k stdin chars in a single job.
  a=signed_exec.execute(self.db,self.request(version=2,argv=[sys.executable,'-c',script],stdin='y'*400000,timeout=30),self.public,self.recipient)
  self.assertTrue(a['ok'],a);self.assertTrue(a['data']['output'].startswith('400000:'));self.assertFalse(a['data']['truncated'])
  self.assertEqual(signed_exec.MAX_PAYLOAD_BYTES,500000)
 def test_signed_title_inside_payload(self):
  job=self.request(version=2,title='نصب ابزار تست روی ماشین مجازی')
  self.assertEqual(signed_exec.validate(job['payload'],job['signature'],self.public,self.recipient)['title'],'نصب ابزار تست روی ماشین مجازی')
  bad=self.request(version=2,title='کوتاه')
  with self.assertRaises(signed_exec.SignedExecError):signed_exec.validate(bad['payload'],bad['signature'],self.public,self.recipient)
 def test_v2_timeout_bounds(self):
  job=self.request(version=2,timeout=900,expires=int(time.time())+1500)
  self.assertEqual(signed_exec.validate(job['payload'],job['signature'],self.public,self.recipient)['timeout'],900)
  for override in ({'version':2,'timeout':901},{'version':1,'timeout':181},{'version':3}):
   with self.assertRaises(signed_exec.SignedExecError):signed_exec.validate(*[self.request(**override)[k] for k in ('payload','signature')],self.public,self.recipient)
 def test_v2_field_validation(self):
  bad=[{'version':2,'extra':1},{'version':1,'stdin':'x'},{'version':2,'stdin':'x'*60001},{'version':2,'stdin':123},
       {'version':2,'env':{'K%d'%i:'v' for i in range(33)}},{'version':2,'env':{'1BAD':'v'}},
       {'version':2,'env':{'BAD-NAME':'v'}},{'version':2,'env':{'OK':'v'*4001}},
       {'version':2,'env':{'OK':123}},{'version':2,'env':{'Path':'a','PATH':'b'}},{'version':2,'env':[]}]
  for override in bad:
   job=self.request(**override)
   with self.subTest(override=str(override)[:60]),self.assertRaises(signed_exec.SignedExecError):
    signed_exec.validate(job['payload'],job['signature'],self.public,self.recipient)
  for missing in ('stdin','env'):
   data=json.loads(self.request(version=2)['payload']);del data[missing];job=self.signed(data)
   with self.assertRaises(signed_exec.SignedExecError):signed_exec.validate(job['payload'],job['signature'],self.public,self.recipient)
 def test_escaped_output_result_stays_deliverable(self):
  a=signed_exec.execute(self.db,self.request(argv=[sys.executable,'-c','print(chr(34)*100000)']),self.public,self.recipient)
  self.assertTrue(a['ok'],a);self.assertTrue(a['data']['truncated'])
  self.assertLessEqual(len(json.dumps(a,ensure_ascii=False,separators=(',',':')).encode()),120000)
 def test_protocol_validates_signature_length_and_fields(self):
  job=self.request();self.assertEqual(decode_job(json.dumps(job).encode())['action'],'exec_signed')
  job['signature']='123'
  with self.assertRaises(ProtocolError):decode_job(json.dumps(job).encode())

 def control(self,kind,**override):
  now=int(time.time());data={'version':3,'id':uuid.uuid4().hex,'recipient':self.recipient,'issued':now,'expires':now+300,'timeout':30,'kind':kind}
  if kind=='desktop':data.update(actions=[],screenshot=True,region=None,max_width=1280)
  if kind=='cancel':data.update(target_job_id=uuid.uuid4().hex)
  data.update(override);job=self.signed(data);job['action']='desktop_signed';return job
 def test_v3_desktop_control_and_redacted_receipt(self):
  job=self.control('desktop',actions=[{'type':'click','x':10,'y':20}])
  handler=Mock(return_value={'image_base64':'SECRET_IMAGE','screen':{'width':100,'height':100}})
  out=signed_exec.execute_control(self.db,job,self.public,self.recipient,handler)
  self.assertTrue(out['ok']);handler.assert_called_once()
  stored=self.db.execute('SELECT result FROM signed_receipts').fetchone()[0]
  self.assertNotIn('SECRET_IMAGE',stored)
  again=signed_exec.execute_control(self.db,job,self.public,self.recipient,handler)
  self.assertFalse(again['ok']);self.assertEqual(handler.call_count,1)
 def test_control_error_names_exception_type(self):
  def boom(obj):raise OverflowError('int too long to convert')
  out=signed_exec.execute_control(self.db,self.control('desktop'),self.public,self.recipient,boom)
  self.assertFalse(out['ok']);self.assertEqual(out['error'],'control operation failed (OverflowError)')
  def known(obj):raise ValueError('screenshot could not be compressed')
  out=signed_exec.execute_control(self.db,self.control('desktop'),self.public,self.recipient,known)
  self.assertFalse(out['ok']);self.assertEqual(out['error'],'ValueError: screenshot could not be compressed')
 def test_v3_cancel_validation_and_timeout_cap(self):
  job=self.control('cancel')
  out=signed_exec.execute_control(self.db,job,self.public,self.recipient,lambda obj:{'cancel_target':obj['target_job_id'],'active':True})
  self.assertTrue(out['ok'])
  bad=self.control('desktop',timeout=31)
  with self.assertRaises(signed_exec.SignedExecError):signed_exec.validate(bad['payload'],bad['signature'],self.public,self.recipient)

 def fast(self,kind,**override):
  now=int(time.time());data={'version':3,'id':uuid.uuid4().hex,'recipient':self.recipient,'issued':now,'expires':now+300,'timeout':55,'kind':kind}
  defaults={'list_windows':{'limit':50},'window_state':{'hwnd':None,'max_elements':250,'max_depth':12,'screenshot':True,'max_width':1600},'element_action':{'token':'s00000001:2','action':'type','text':'سلام','screenshot':False,'max_width':1600},'run_steps':{'steps':[{'type':'wait','ms':0}],'observe':'both','hwnd':None,'max_elements':250,'max_depth':12,'max_width':1600,'delay_ms':0}}
  data.update(defaults[kind]);data.update(override);job=self.signed(data);job['action']='desktop_signed';return job
 def test_fast_desktop_kinds_validate_and_redact_receipt(self):
  for kind in ('list_windows','window_state','element_action','run_steps'):
   job=self.fast(kind)
   obj=signed_exec.validate(job['payload'],job['signature'],self.public,self.recipient)
   self.assertEqual(obj['kind'],kind)
  handler=Mock(return_value={'ok':True,'screenshot':{'data':'SECRET_IMAGE'}})
  out=signed_exec.execute_control(self.db,self.fast('element_action'),self.public,self.recipient,handler)
  self.assertTrue(out['ok']);handler.assert_called_once()
  stored=self.db.execute('SELECT result FROM signed_receipts').fetchone()[0]
  self.assertNotIn('SECRET_IMAGE',stored);self.assertNotIn('سلام',stored)
 def test_fast_desktop_validation_caps(self):
  bad=[self.fast('list_windows',limit=101),self.fast('window_state',max_elements=501),self.fast('window_state',hwnd=-1),self.fast('element_action',token='bad'),self.fast('element_action',action='click',text='x'),self.fast('element_action',text='x'*2001),self.fast('run_steps',steps=[]),self.fast('run_steps',steps=[{'type':'wait','ms':0}]*257),self.fast('run_steps',observe='everything'),self.fast('run_steps',delay_ms=2001),self.fast('run_steps',timeout=56)]
  for job in bad:
   with self.assertRaises(signed_exec.SignedExecError):
    signed_exec.validate(job['payload'],job['signature'],self.public,self.recipient)
 def test_unchanged_since_optional_on_screenshot_kinds(self):
  for job in (self.control('desktop',unchanged_since='a'*32),self.fast('window_state',unchanged_since='b'*32),self.fast('run_steps',unchanged_since=None)):
   obj=signed_exec.validate(job['payload'],job['signature'],self.public,self.recipient)
   self.assertIn('unchanged_since',obj)
  for job in (self.control('desktop',unchanged_since='nope'),self.control('cancel',unchanged_since='a'*32)):
   with self.assertRaises(signed_exec.SignedExecError):
    signed_exec.validate(job['payload'],job['signature'],self.public,self.recipient)
 def test_desktop_batch_cap_256(self):
  # Outer cap is 256 everywhere: 64 and 256 validate, 257 is rejected.
  for count in (64,256):
   clicks=[{'type':'click','x':i,'y':i} for i in range(count)]
   job=self.control('desktop',actions=clicks,max_width=0)
   obj=signed_exec.validate(job['payload'],job['signature'],self.public,self.recipient)
   self.assertEqual(len(obj['actions']),count)
   job=self.fast('run_steps',steps=[{'type':'wait','ms':0}]*count)
   obj=signed_exec.validate(job['payload'],job['signature'],self.public,self.recipient)
   self.assertEqual(len(obj['steps']),count)
  with self.assertRaises(signed_exec.SignedExecError):
   job=self.control('desktop',actions=[{'type':'click','x':0,'y':0}]*257)
   signed_exec.validate(job['payload'],job['signature'],self.public,self.recipient)
 def test_cancel_event_kills_process(self):
  import threading
  event=threading.Event();threading.Timer(0.3,event.set).start()
  started=time.monotonic()
  out=signed_exec.run_process([sys.executable,'-c','import time;time.sleep(10)'],self.tmp.name,20,cancel_event=event)
  self.assertTrue(out['cancelled']);self.assertLess(time.monotonic()-started,5)
if __name__=='__main__':unittest.main()
