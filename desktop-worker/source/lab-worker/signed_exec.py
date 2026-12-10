"""Controller-signed command runner for a dedicated isolated VM.

No authentication or VM boundary can protect secrets on the VM from an approved
controller. Payload/output transit the relay without end-to-end encryption.
The local receipt database prevents rerunning an accepted request ID; a crash
can leave its final outcome unknown. Do not run this on a personal host.
"""
from __future__ import annotations
import codecs, hashlib, hmac, json, os, re, sqlite3, subprocess, sys, threading, time
from pathlib import Path
from process_job import WindowsJob, kill_tree
from moory.lab_protocol import _unique_pairs

DOMAIN=b'moory-lab-exec-v1\n'
_ID=re.compile(r'[a-f0-9]{32}\Z')
DER_SHA256=bytes.fromhex('3031300d060960864801650304020105000420')
class SignedExecError(ValueError): pass

def verify_signature(payload:str, signature:str, public:dict)->None:
    try:
        if set(public)!={'algorithm','n','e'} or public['algorithm']!='RSA3072-PKCS1v15-SHA256' or public['e']!=65537: raise ValueError()
        n=int(public['n'],16); width=(n.bit_length()+7)//8
        if width!=384 or not isinstance(signature,str) or not re.fullmatch('[a-f0-9]{768}',signature): raise ValueError()
        sig=int(signature,16)
        if sig>=n: raise ValueError()
        digest=hashlib.sha256(DOMAIN+payload.encode('utf-8')).digest(); expected_digest=DER_SHA256+digest
        em=pow(sig,65537,n).to_bytes(width,'big'); padding=width-len(expected_digest)-3
        expected=b'\x00\x01'+b'\xff'*padding+b'\x00'+expected_digest
        if padding<8 or not hmac.compare_digest(em,expected): raise ValueError()
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError):raise SignedExecError('invalid signature') from None

def validate(payload,signature,public,recipient,now=None):
    if not isinstance(payload,str) or len(payload.encode('utf-8'))>16000:raise SignedExecError('invalid payload')
    verify_signature(payload,signature,public)
    try: obj=json.loads(payload,object_pairs_hook=_unique_pairs)
    except (ValueError,RecursionError):raise SignedExecError('invalid payload') from None
    if not isinstance(obj,dict) or set(obj)!={'version','id','recipient','issued','expires','argv','cwd','timeout'}:raise SignedExecError('invalid fields')
    if obj['version']!=1 or not isinstance(obj['id'],str) or not _ID.fullmatch(obj['id']):raise SignedExecError('invalid request id')
    if not isinstance(recipient,str) or not _ID.fullmatch(recipient) or obj['recipient']!=recipient:raise SignedExecError('incorrect recipient')
    now=int(time.time()) if now is None else now
    if any(type(obj[k]) is not int for k in ('issued','expires','timeout')) or not 1<=obj['timeout']<=180:raise SignedExecError('invalid time')
    if obj['issued']>now+60 or obj['expires']<now or obj['expires']<=obj['issued'] or obj['expires']-obj['issued']>1800:raise SignedExecError('expired request')
    if not isinstance(obj['argv'],list) or not 1<=len(obj['argv'])<=64 or any(not isinstance(a,str) or not a or '\x00' in a or len(a)>4000 for a in obj['argv']):raise SignedExecError('invalid argv')
    if not isinstance(obj['cwd'],str) or not obj['cwd'] or '\x00' in obj['cwd'] or len(obj['cwd'])>2000 or not Path(obj['cwd']).is_absolute():raise SignedExecError('invalid cwd')
    return obj

def run_process(argv,cwd,timeout,on_output=None):
    # A waiting bootstrap is assigned to a Windows job BEFORE starting the target.
    # Job-close kills descendants. This is defense-in-depth, not an OS sandbox.
    bootstrap="import json,subprocess,sys; a=json.loads(sys.stdin.readline()); r=subprocess.run(a,stdin=subprocess.DEVNULL); sys.exit(r.returncode)"
    flags=getattr(subprocess,'CREATE_NO_WINDOW',0) if os.name=='nt' else 0
    job=WindowsJob(max_processes=32,max_memory=8*1024*1024*1024) if os.name=='nt' else None
    p=None; reader=None; buf=bytearray();truncated=False
    def consume():
        nonlocal truncated
        decoder=codecs.getincrementaldecoder('utf-8')('replace')
        while True:
            data=os.read(p.stdout.fileno(),4096)
            if not data:break
            left=max(0,16000-len(buf));part=data[:left];buf.extend(part)
            if len(data)>left:truncated=True
            if part and on_output:
                text=decoder.decode(part)
                text=''.join(c if c.isprintable() or c in '\n\t' else ' ' for c in text)
                if text:
                    try:on_output(text)
                    except Exception:pass # never block draining the child output
    try:
        p=subprocess.Popen([sys.executable,'-I','-u','-c',bootstrap],cwd=cwd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=flags,start_new_session=os.name!='nt')
        if job:job.assign(p)
        reader=threading.Thread(target=consume,daemon=True);reader.start()
        p.stdin.write((json.dumps(argv,ensure_ascii=True)+'\n').encode('ascii'));p.stdin.close()
        timed_out=False
        try: code=p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out=True;kill_tree(p,job);p.wait(timeout=10);code=p.returncode;job=None
        finally:
            if job or os.name!='nt':kill_tree(p,job);job=None
        reader.join(timeout=3)
        if not reader.is_alive():p.stdout.close()
        return {'exit_code':code,'timed_out':timed_out,'output':buf.decode('utf-8','replace'),'truncated':truncated or reader.is_alive()}
    except Exception:
        if p is not None:
            try:kill_tree(p,job);p.wait(timeout=5)
            except Exception:pass
            job=None
        raise
    finally:
        if job:job.close()

def execute(db:sqlite3.Connection, job:dict, public:dict, recipient:str, *, now=None, runner=run_process):
    obj=validate(job['payload'],job['signature'],public,recipient,now)
    digest=hashlib.sha256(job['payload'].encode('utf-8')).hexdigest()
    db.execute('CREATE TABLE IF NOT EXISTS signed_receipts(id TEXT PRIMARY KEY, digest TEXT NOT NULL, state TEXT NOT NULL, result TEXT, expires INTEGER NOT NULL)');db.commit()
    row=db.execute('SELECT digest,state,result FROM signed_receipts WHERE id=?',(obj['id'],)).fetchone()
    if row:
        if row[0]!=digest:raise SignedExecError('request identity conflict')
        if row[1]=='done':return json.loads(row[2])
        return {'ok':False,'error':'Previously started; outcome unknown. Not rerun.'}
    # Reserve durably BEFORE launching, to favor at-most-once over availability.
    db.execute('INSERT INTO signed_receipts VALUES(?,?,?,?,?)',(obj['id'],digest,'running',None,obj['expires']));db.commit()
    try:
        if not Path(obj['cwd']).is_dir():raise OSError('invalid working directory')
        result={'ok':True,'data':runner(obj['argv'],obj['cwd'],obj['timeout'])}
    except Exception:
        result={'ok':False,'error':'Process could not complete; inspect VM locally if needed.'}
    encoded=json.dumps(result,ensure_ascii=False,separators=(',',':'))
    db.execute('UPDATE signed_receipts SET state=?,result=? WHERE id=?',('done',encoded,obj['id']));db.commit()
    return result
