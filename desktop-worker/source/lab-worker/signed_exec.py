"""Controller-signed command runner for a dedicated isolated VM.

No authentication or VM boundary can protect secrets on the VM from an approved
controller. Payload/output transit the relay without end-to-end encryption.
The local receipt database prevents rerunning an accepted request ID; a crash
can leave its final outcome unknown. Do not run this on a personal host.
"""
from __future__ import annotations
import codecs, hashlib, hmac, inspect, json, os, re, sqlite3, subprocess, sys, threading, time
from pathlib import Path
from process_job import WindowsJob, kill_tree
from moory.lab_protocol import _unique_pairs, clean_job_title, ProtocolError

DOMAIN=b'moory-lab-exec-v1\n'
# Sized so one signed job carries a whole gzip+base64 patch (~340 KB of
# diff) in stdin: no chunked transfer jobs, one worker-log row per sync.
MAX_PAYLOAD_BYTES=500000
MAX_OUTPUT_BYTES=100000
MAX_STDIN_CHARS=450000
MAX_ENV_ITEMS=32
MAX_ENV_VALUE_CHARS=4000
_ID=re.compile(r'[a-f0-9]{32}\Z')
_ENV_NAME=re.compile(r'[A-Za-z_][A-Za-z0-9_]*\Z')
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

def _validate_env(env):
    if not isinstance(env,dict) or len(env)>MAX_ENV_ITEMS:raise SignedExecError('invalid env')
    seen=set()
    for name,value in env.items():
        # Windows environment names are case-insensitive; reject ambiguous pairs.
        if not isinstance(name,str) or not _ENV_NAME.fullmatch(name) or name.casefold() in seen:raise SignedExecError('invalid env')
        if not isinstance(value,str) or len(value)>MAX_ENV_VALUE_CHARS or '\x00' in value:raise SignedExecError('invalid env')
        seen.add(name.casefold())
    return env

def validate(payload,signature,public,recipient,now=None):
    if not isinstance(payload,str) or len(payload.encode('utf-8'))>MAX_PAYLOAD_BYTES:raise SignedExecError('invalid payload')
    verify_signature(payload,signature,public)
    try: obj=json.loads(payload,object_pairs_hook=_unique_pairs)
    except (ValueError,RecursionError):raise SignedExecError('invalid payload') from None
    if not isinstance(obj,dict) or type(obj.get('version')) is not int or obj['version'] not in (1,2,3):raise SignedExecError('invalid fields')
    if obj['version']==3:
        kind=obj.get('kind')
        if kind not in ('exec','desktop','cancel','list_windows','window_state','element_action','run_steps'):raise SignedExecError('invalid fields')
        fields={'version','id','recipient','issued','expires','timeout','kind'}
        if kind=='exec':fields|={'argv','cwd','stdin','env'}
        elif kind=='desktop':fields|={'actions','screenshot','region','max_width'}
        elif kind=='cancel':fields|={'target_job_id'}
        elif kind=='list_windows':fields|={'limit'}
        elif kind=='window_state':fields|={'hwnd','max_elements','max_depth','screenshot','max_width'}
        elif kind=='element_action':fields|={'token','action','text','screenshot','max_width'}
        else:fields|={'steps','observe','hwnd','max_elements','max_depth','max_width','delay_ms'}
    else:
        kind='exec'
        fields={'version','id','recipient','issued','expires','argv','cwd','timeout'}
        if obj['version']==2:fields|={'stdin','env'}
    # Stage 5: screenshot kinds may carry the previous frame_id so an
    # unchanged screen returns without encoding or transferring a JPEG.
    optional={'unchanged_since'} if kind in ('desktop','window_state','element_action','run_steps') else set()
    if set(obj) not in (fields,fields|{'title'},fields|optional,fields|optional|{'title'}):raise SignedExecError('invalid fields')
    if 'unchanged_since' in obj and obj['unchanged_since'] is not None and not (isinstance(obj['unchanged_since'],str) and _ID.fullmatch(obj['unchanged_since'])):raise SignedExecError('invalid unchanged_since')
    obj['kind']=kind
    if 'title' in obj:
        try:obj['title']=clean_job_title(obj['title'])
        except ProtocolError:raise SignedExecError('invalid title') from None
    if not isinstance(obj['id'],str) or not _ID.fullmatch(obj['id']):raise SignedExecError('invalid request id')
    if not isinstance(recipient,str) or not _ID.fullmatch(recipient) or obj['recipient']!=recipient:raise SignedExecError('incorrect recipient')
    now=int(time.time()) if now is None else now
    max_timeout=180 if obj['version']==1 else 30 if kind in ('desktop','cancel') else 55 if kind in ('list_windows','window_state','element_action','run_steps') else 900
    if any(type(obj[k]) is not int for k in ('issued','expires','timeout')) or not 1<=obj['timeout']<=max_timeout:raise SignedExecError('invalid time')
    if obj['issued']>now+60 or obj['expires']<now or obj['expires']<=obj['issued'] or obj['expires']-obj['issued']>1800:raise SignedExecError('expired request')
    if kind=='exec':
        if not isinstance(obj['argv'],list) or not 1<=len(obj['argv'])<=64 or any(not isinstance(a,str) or not a or '\x00' in a or len(a)>4000 for a in obj['argv']):raise SignedExecError('invalid argv')
        if not isinstance(obj['cwd'],str) or not obj['cwd'] or '\x00' in obj['cwd'] or len(obj['cwd'])>2000 or not Path(obj['cwd']).is_absolute():raise SignedExecError('invalid cwd')
        if obj['version']==1:
            obj['stdin']='';obj['env']={}
        else:
            if not isinstance(obj['stdin'],str) or len(obj['stdin'])>MAX_STDIN_CHARS:raise SignedExecError('invalid stdin')
            _validate_env(obj['env'])
    elif kind=='desktop':
        # Outer batch cap is 256 everywhere (helper, run_steps, desktop).
        if not isinstance(obj['actions'],list) or len(obj['actions'])>256:raise SignedExecError('invalid desktop actions')
        if type(obj['screenshot']) is not bool:raise SignedExecError('invalid desktop screenshot')
        if obj['region'] is not None and (not isinstance(obj['region'],dict) or set(obj['region'])!={'x','y','width','height'} or any(type(obj['region'][k]) is not int for k in obj['region'])):raise SignedExecError('invalid desktop region')
        if type(obj['max_width']) is not int or not (obj['max_width']==0 or 320<=obj['max_width']<=1920):raise SignedExecError('invalid desktop width')
    elif kind=='cancel':
        if not isinstance(obj['target_job_id'],str) or not _ID.fullmatch(obj['target_job_id']):raise SignedExecError('invalid cancel target')
    elif kind in ('list_windows','window_state','element_action','run_steps'):
        # Shape and caps only; deep validation (step contents, token
        # liveness, typed-text rules) happens in desktop_fast before
        # anything runs, and its errors never echo typed text.
        def _int(name,lo,hi):
            if type(obj[name]) is not int or not lo<=obj[name]<=hi:raise SignedExecError('invalid fast desktop field')
        def _hwnd():
            if obj['hwnd'] is not None and (type(obj['hwnd']) is not int or not 0<obj['hwnd']<2**63):raise SignedExecError('invalid fast desktop hwnd')
        if kind=='list_windows':_int('limit',1,100)
        elif kind=='window_state':
            _hwnd();_int('max_elements',1,500);_int('max_depth',0,32);_int('max_width',0,1920)
            if 0<obj['max_width']<320:raise SignedExecError('invalid fast desktop field')
            if type(obj['screenshot']) is not bool:raise SignedExecError('invalid fast desktop screenshot')
        elif kind=='element_action':
            if not isinstance(obj['token'],str) or not re.fullmatch(r's[0-9a-f]{8}:[0-9]{1,4}',obj['token']):raise SignedExecError('invalid element token')
            if obj['action'] not in ('click','type','focus'):raise SignedExecError('invalid element action')
            if not isinstance(obj['text'],str) or len(obj['text'])>2000:raise SignedExecError('invalid element text')
            if obj['action']!='type' and obj['text']:raise SignedExecError('invalid element text')
            _int('max_width',0,1920)
            if 0<obj['max_width']<320:raise SignedExecError('invalid fast desktop field')
            if type(obj['screenshot']) is not bool:raise SignedExecError('invalid fast desktop screenshot')
        else:
            if not isinstance(obj['steps'],list) or not 1<=len(obj['steps'])<=256:raise SignedExecError('invalid run_steps steps')
            if obj['observe'] not in ('none','screenshot','window_state','both'):raise SignedExecError('invalid run_steps observe')
            _hwnd();_int('max_elements',1,500);_int('max_depth',0,32);_int('max_width',0,1920)
            if 0<obj['max_width']<320:raise SignedExecError('invalid fast desktop field')
            _int('delay_ms',0,2000)
    return obj

def run_process(argv,cwd,timeout,on_output=None,stdin='',env=None,cancel_event=None):
    if not isinstance(stdin,str) or len(stdin)>MAX_STDIN_CHARS:raise SignedExecError('invalid stdin')
    env={} if env is None else _validate_env(env)
    # A waiting bootstrap is assigned to a Windows job BEFORE starting the target.
    # Job-close kills descendants. This is defense-in-depth, not an OS sandbox.
    # Protocol: one JSON header line {argv, env}, then the raw stdin bytes for
    # the target. The header is data, never shell text, so nothing is injected.
    # The bootstrap forwards stdin on a daemon thread; the parent writes on its
    # own thread while draining output, so a full pipe cannot deadlock either side.
    bootstrap=(
        "import json,os,subprocess,sys,threading\n"
        "h=json.loads(sys.stdin.buffer.readline())\n"
        "e=dict(os.environ)\n"
        "for k in list(e):\n"
        " if k.upper() in [x.upper() for x in h['env']]:del e[k]\n"
        "e.update(h['env'])\n"
        "r=subprocess.Popen(h['argv'],stdin=subprocess.PIPE,env=e)\n"
        "def feed():\n"
        " try:\n"
        "  while True:\n"
        "   d=sys.stdin.buffer.read1(65536)\n"
        "   if not d:break\n"
        "   r.stdin.write(d);r.stdin.flush()\n"
        " except (BrokenPipeError,OSError,ValueError):pass\n"
        " finally:\n"
        "  try:r.stdin.close()\n"
        "  except (BrokenPipeError,OSError,ValueError):pass\n"
        "threading.Thread(target=feed,daemon=True).start()\n"
        "sys.exit(r.wait())\n"
    )
    flags=getattr(subprocess,'CREATE_NO_WINDOW',0) if os.name=='nt' else 0
    job=WindowsJob(max_processes=32,max_memory=8*1024*1024*1024) if os.name=='nt' else None
    p=None; reader=None; buf=bytearray();truncated=False
    def consume():
        nonlocal truncated
        decoder=codecs.getincrementaldecoder('utf-8')('replace')
        while True:
            data=os.read(p.stdout.fileno(),4096)
            if not data:break
            left=max(0,MAX_OUTPUT_BYTES-len(buf));part=data[:left];buf.extend(part)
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
        header=(json.dumps({'argv':argv,'env':env},ensure_ascii=True,separators=(',',':'))+'\n').encode('ascii')
        data=header+stdin.encode('utf-8')
        def write_stdin():
            try:
                view=memoryview(data)
                while view:
                    written=p.stdin.write(view[:65536])
                    if not written:break
                    view=view[written:]
                p.stdin.flush()
            except (BrokenPipeError,OSError,ValueError):pass
            finally:
                try:p.stdin.close()
                except (BrokenPipeError,OSError,ValueError):pass
        writer=threading.Thread(target=write_stdin,daemon=True);writer.start()
        timed_out=False;cancelled=False
        deadline=time.monotonic()+timeout
        while True:
            remaining=deadline-time.monotonic()
            if cancel_event is not None and cancel_event.is_set():
                cancelled=True;kill_tree(p,job);p.wait(timeout=10);code=p.returncode;job=None;break
            if remaining<=0:
                timed_out=True;kill_tree(p,job);p.wait(timeout=10);code=p.returncode;job=None;break
            try:
                code=p.wait(timeout=min(0.1,remaining));break
            except subprocess.TimeoutExpired:
                continue
        if job or os.name!='nt':kill_tree(p,job);job=None
        reader.join(timeout=3);writer.join(timeout=3)
        if not reader.is_alive():p.stdout.close()
        return {'exit_code':code,'timed_out':timed_out,'cancelled':cancelled,'output':buf.decode('utf-8','replace'),'truncated':truncated or reader.is_alive()}
    except Exception:
        if p is not None:
            try:kill_tree(p,job);p.wait(timeout=5)
            except Exception:pass
            job=None
        raise
    finally:
        if job:job.close()

def execute(db:sqlite3.Connection, job:dict, public:dict, recipient:str, *, now=None, runner=run_process, cancel_event=None):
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
        if obj.get('kind')!='exec':raise SignedExecError('not an exec request')
        kwargs={'stdin':obj['stdin'],'env':obj['env']}
        if 'cancel_event' in inspect.signature(runner).parameters:kwargs['cancel_event']=cancel_event
        result={'ok':True,'data':runner(obj['argv'],obj['cwd'],obj['timeout'],**kwargs)}
    except Exception:
        result={'ok':False,'error':'Process could not complete; inspect VM locally if needed.'}
    # Output may hold 100000 bytes, but JSON escaping (quotes, controls) can
    # expand it past the 131072-byte result transport. Trim only then, so a
    # result is always deliverable instead of retrying forever.
    data=result.get('data') if isinstance(result,dict) else None
    if isinstance(data,dict) and isinstance(data.get('output'),str):
        while len(json.dumps(result,ensure_ascii=False,separators=(',',':')).encode('utf-8'))>120000 and data['output']:
            data['output']=data['output'][:max(0,len(data['output'])-4096)];data['truncated']=True
    encoded=json.dumps(result,ensure_ascii=False,separators=(',',':'))
    db.execute('UPDATE signed_receipts SET state=?,result=? WHERE id=?',('done',encoded,obj['id']));db.commit()
    return result


def execute_control(db:sqlite3.Connection, job:dict, public:dict, recipient:str, handler, *, now=None):
    """Verify + anti-replay a signed desktop/cancel request, then run handler.

    The receipt stores only a redacted outcome: screenshots and typed text
    must never persist in the worker database. A duplicate therefore returns
    an explicit not-rerun error instead of the original image/result.
    """
    obj=validate(job['payload'],job['signature'],public,recipient,now)
    if obj.get('kind') not in ('desktop','cancel','list_windows','window_state','element_action','run_steps'):raise SignedExecError('not a control request')
    digest=hashlib.sha256(job['payload'].encode('utf-8')).hexdigest()
    db.execute('CREATE TABLE IF NOT EXISTS signed_receipts(id TEXT PRIMARY KEY, digest TEXT NOT NULL, state TEXT NOT NULL, result TEXT, expires INTEGER NOT NULL)');db.commit()
    row=db.execute('SELECT digest,state,result FROM signed_receipts WHERE id=?',(obj['id'],)).fetchone()
    if row:
        if row[0]!=digest:raise SignedExecError('request identity conflict')
        return {'ok':False,'error':'Previously started; outcome unknown. Not rerun.'}
    db.execute('INSERT INTO signed_receipts VALUES(?,?,?,?,?)',(obj['id'],digest,'running',None,obj['expires']));db.commit()
    try:
        data=handler(obj)
        if not isinstance(data,dict):raise ValueError('invalid control result')
        result={'ok':True,'data':data}
    except Exception as exc:
        # Handler errors are fixed, non-sensitive strings by contract.
        # Name the exception type so a failure is diagnosable from the
        # result alone; the message of an unexpected error is not echoed.
        message=(f'{type(exc).__name__}: {str(exc)[:180]}' if isinstance(exc,(ValueError,RuntimeError,OSError))
                 else f'control operation failed ({type(exc).__name__})')
        result={'ok':False,'error':message or 'control operation failed'}
    redacted={'ok':result['ok'],'redacted':True}
    if result['ok'] and isinstance(result.get('data'),dict) and isinstance(result['data'].get('cancel_target'),str):
        redacted['cancel_target']=result['data']['cancel_target']
    db.execute('UPDATE signed_receipts SET state=?,result=? WHERE id=?',('done',json.dumps(redacted,separators=(',',':')),obj['id']));db.commit()
    return result
