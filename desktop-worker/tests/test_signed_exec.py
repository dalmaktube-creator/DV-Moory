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
 def request(self,**override):
  now=int(time.time());data={'version':1,'id':uuid.uuid4().hex,'recipient':self.recipient,'issued':now,'expires':now+300,'argv':[sys.executable,'-c','print(42)'],'cwd':self.tmp.name,'timeout':10};data.update(override)
  payload=json.dumps(data,ensure_ascii=False,separators=(',',':'));sig=self.key.sign(signed_exec.DOMAIN+payload.encode(),padding.PKCS1v15(),hashes.SHA256()).hex()
  return {'id':uuid.uuid4().hex,'action':'exec_signed','payload':payload,'signature':sig}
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
  a=signed_exec.execute(self.db,self.request(argv=[sys.executable,'-c','print("x"*30000)']),self.public,self.recipient)
  self.assertTrue(a['data']['truncated']);self.assertLessEqual(len(a['data']['output'].encode()),16000)
 def test_output_is_streamed_before_process_finishes(self):
  observed=[]
  result=signed_exec.run_process([sys.executable,'-u','-c','import time; print("LIVE",flush=True); time.sleep(1.5)'],self.tmp.name,5,on_output=lambda text:observed.append((time.monotonic(),text)))
  finished=time.monotonic()
  self.assertEqual(result['exit_code'],0);self.assertTrue(any('LIVE' in t for _,t in observed));self.assertGreater(finished-observed[0][0],0.5)
 def test_protocol_validates_signature_length_and_fields(self):
  job=self.request();self.assertEqual(decode_job(json.dumps(job).encode())['action'],'exec_signed')
  job['signature']='123'
  with self.assertRaises(ProtocolError):decode_job(json.dumps(job).encode())
if __name__=='__main__':unittest.main()
