"""Desktop worker backend: bounded lab actions plus optional signed execution.
The JSON payload byte counters exclude TLS, HTTP headers, VPN overhead, failed
partial transfers, and unrelated application downloads. This is not a sandbox.
"""
from __future__ import annotations
import datetime as dt, hashlib, json, os, queue as queue_module, sqlite3, sys, threading, time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, build_opener
from worker import NoRedirect, base_url
from worker_core import execute, WorkerError, looks_like_windows_vm
from moory.lab_protocol import sign_request, MAX_MESSAGE_BYTES
import secrets
import signed_exec
import live_client
import worker_settings
import desktop_freeze

stop=threading.Event()
sample_lock=threading.Lock()
emit_lock=threading.Lock()
sample_ready=threading.Event()
latest_sample=None
active_jobs={}
active_lock=threading.Lock()
pending_lock=threading.Lock()
interactive_until=0.0
# Live channel (stage 4): one outbound WebSocket accelerator over the
# same queue.  Polling stays as fallback and pauses while live is up.
live=None
settings_store=worker_settings.SettingsStore()
last_health={}
lane_locks={'normal':threading.Lock(),'control':threading.Lock()}
lane_running={}
lane_running_lock=threading.Lock()
# Gateway bounds live dispatch to one in-flight job per lane, so these
# queues stay tiny; unbounded avoids ever blocking the socket reader.
live_queues={'normal':queue_module.Queue(),'control':queue_module.Queue()}
def busy_lanes():
    with lane_running_lock:return set(lane_running)
def emit(kind,**data):
    with emit_lock:
        print(json.dumps({'kind':kind,**data},ensure_ascii=True,separators=(',',':')),flush=True)

class Stats:
    def __init__(self,db):
        self.db_path=str(db);self.lock=threading.RLock();self.db=sqlite3.connect(str(db),check_same_thread=False,timeout=5);self.db.execute('PRAGMA busy_timeout=5000')
        self.db.execute('CREATE TABLE IF NOT EXISTS traffic(day TEXT PRIMARY KEY, sent INTEGER NOT NULL, received INTEGER NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, at TEXT NOT NULL, level TEXT NOT NULL, message TEXT NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS adapter_traffic(day TEXT NOT NULL, adapter TEXT NOT NULL, sent INTEGER NOT NULL, received INTEGER NOT NULL, PRIMARY KEY(day,adapter))')
        self.db.commit(); self.sent=0; self.received=0; self.pending_results={}; self.adapter_previous=None; self.adapter_sent=0; self.adapter_received=0
    def event(self,level,message):
        with self.lock:self._event(level,message)
    def _event(self,level,message):
        now=dt.datetime.now().astimezone().isoformat(timespec='seconds')
        # Messages are fixed application strings, not remote payloads or keys.
        self.db.execute('INSERT INTO events(at,level,message) VALUES(?,?,?)',(now,level,message))
        self.db.execute('DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 10000)')
        self.db.commit();emit('log',at=now,level=level,message=message)
    def traffic(self,sent,received):
        with self.lock:self._traffic(sent,received)
    def _traffic(self,sent,received):
        if min(sent,received)<0:raise ValueError('invalid byte counts')
        day=dt.date.today().isoformat();self.sent+=sent;self.received+=received
        self.db.execute('INSERT INTO traffic VALUES(?,?,?) ON CONFLICT(day) DO UPDATE SET sent=sent+excluded.sent,received=received+excluded.received',(day,sent,received));self.db.commit()
        row=self.db.execute('SELECT sent,received FROM traffic WHERE day=?',(day,)).fetchone()
        emit('traffic',session_sent=self.sent,session_received=self.received,today_sent=row[0],today_received=row[1])
        rows=self.db.execute('SELECT day,sent,received FROM traffic ORDER BY day DESC LIMIT 30').fetchall()
        emit('history',rows=[{'day':d,'sent':s,'received':r} for d,s,r in rows])
    def snapshot(self):
        with self.lock:self._snapshot()
    def _snapshot(self):
        day=dt.date.today().isoformat();row=self.db.execute('SELECT sent,received FROM traffic WHERE day=?',(day,)).fetchone() or (0,0)
        emit('traffic',session_sent=self.sent,session_received=self.received,today_sent=row[0],today_received=row[1])
        emit('history_begin')
        for at,level,message in reversed(self.db.execute('SELECT at,level,message FROM events ORDER BY id DESC LIMIT 200').fetchall()): emit('log',at=at,level=level,message=message,history=True)
        emit('history_end')
        rows=self.db.execute('SELECT day,sent,received FROM traffic ORDER BY day DESC LIMIT 30').fetchall()
        emit('history',rows=[{'day':d,'sent':s,'received':r} for d,s,r in rows])
    def adapter_snapshot(self,adapter):
        with self.lock:self._adapter_snapshot(adapter)
    def _adapter_snapshot(self,adapter):
        if not isinstance(adapter,str) or len(adapter)>200:return
        day=dt.date.today().isoformat()
        row=self.db.execute('SELECT sent,received FROM adapter_traffic WHERE day=? AND adapter=?',(day,adapter)).fetchone() or (0,0)
        emit('adapter_traffic',session_sent=self.adapter_sent,session_received=self.adapter_received,today_sent=row[0],today_received=row[1])
        rows=self.db.execute('SELECT day,sent,received FROM adapter_traffic WHERE adapter=? ORDER BY day DESC LIMIT 30',(adapter,)).fetchall()
        emit('adapter_history',rows=[{'day':d,'sent':s,'received':r} for d,s,r in rows])
    def adapter_sample(self,sample,adapter):
        with self.lock:self._adapter_sample(sample,adapter)
    def _adapter_sample(self,sample,adapter):
        if not isinstance(sample,dict) or sample.get('adapter')!=adapter:return
        sent,received=sample.get('sent'),sample.get('received')
        if type(sent) is not int or type(received) is not int or not 0<=sent<2**63 or not 0<=received<2**63:return
        previous=self.adapter_previous;self.adapter_previous=(sent,received)
        if previous is not None and sent>=previous[0] and received>=previous[1]:
            ds,dr=sent-previous[0],received-previous[1];self.adapter_sent+=ds;self.adapter_received+=dr
            day=dt.date.today().isoformat();self.db.execute('INSERT INTO adapter_traffic VALUES(?,?,?,?) ON CONFLICT(day,adapter) DO UPDATE SET sent=sent+excluded.sent,received=received+excluded.received',(day,adapter,ds,dr));self.db.commit()
        self._adapter_snapshot(adapter)
    def close(self):self.db.close()

def send(origin,key,path,obj,stats):
    body=json.dumps(obj,ensure_ascii=False,separators=(',',':')).encode('utf-8')
    if len(body)>MAX_MESSAGE_BYTES:raise ValueError('oversize request')
    timestamp=int(time.time());nonce=secrets.token_hex(16);signature=sign_request(key,'POST',path,timestamp,nonce,body)
    req=Request(origin+path,body,{'Content-Type':'application/json','X-Lab-Timestamp':str(timestamp),'X-Lab-Nonce':nonce,'X-Lab-Signature':signature},method='POST')
    # Count JSON bodies only once a response is obtained; partial failures are excluded.
    try:
        with build_opener(NoRedirect()).open(req,timeout=30) as r: raw=r.read(MAX_MESSAGE_BYTES+1)
    except HTTPError as e:
        raw=e.read(MAX_MESSAGE_BYTES+1);stats.traffic(len(body),len(raw));raise
    stats.traffic(len(body),len(raw))
    if len(raw)>MAX_MESSAGE_BYTES:raise ValueError('oversize response')
    parsed=json.loads(raw.decode('utf-8'))
    if not isinstance(parsed,dict):raise ValueError('invalid response')
    # A successful authenticated HTTPS exchange confirms only the VM-to-gateway leg.
    emit('contact')
    return parsed

def _signed_db(stats):
    db=sqlite3.connect(stats.db_path,timeout=5)
    db.execute('PRAGMA busy_timeout=5000')
    return db

def _emit_health(output,elapsed_ms):
    # Health split for the popup: network ping (live EWMA), job
    # execution time, and screenshot encode time/size stay separate.
    # Only metadata is emitted; image data never reaches the GUI log.
    global last_health
    shot=None
    def walk(value):
        nonlocal shot
        if shot is not None:return
        if isinstance(value,dict):
            if value.get('format')=='jpeg' and 'encode_ms' in value:shot=value;return
            for item in value.values():walk(item)
        elif isinstance(value,list):
            for item in value:walk(item)
    walk(output)
    health={'exec_ms':elapsed_ms}
    if live is not None:health.update(live.ping.snapshot())
    if shot is not None:
        for key in ('width','height','bytes','kb','quality','max_edge','max_kb','mode','preset','scale','capture_ms','encode_ms','encode_attempts','capped','unchanged'):
            if key in shot:health['shot_'+key]=shot[key]
    last_health=health
    emit('health',**health)

def serve_once(origin,key,root,stats,allow_tests,exec_config=None,lane='normal'):
    response=send(origin,key,'/lab/v1/poll',{'lane':lane} if lane=='control' else {},stats)
    claim=response.get('claim')
    if claim is None:return False
    if not isinstance(claim,dict) or set(claim)!={'job','lease_id'}:raise ValueError('invalid claim')
    job,lease=claim['job'],claim['lease_id']
    if not isinstance(job,dict) or not isinstance(job.get('id'),str) or not isinstance(lease,str):raise ValueError('invalid claim')
    return execute_claim(origin,key,root,stats,allow_tests,exec_config,job,lease,lane)

def _is_cancel_job(job):
    try:
        return json.loads(job.get('payload','')).get('kind')=='cancel'
    except (ValueError,AttributeError):
        return False

def execute_claim(origin,key,root,stats,allow_tests,exec_config,job,lease,lane,deliver=None):
    # One job at a time per lane, whichever transport claimed it; the
    # control lane (cancel/desktop) still runs beside a normal job.
    with lane_locks[lane]:
        with lane_running_lock:lane_running[lane]=job['id']
        if live is not None:live.send_busy(lane,job['id'])
        # Owner take-back is armed for every job except cancel itself:
        # the owner's first physical click/key freezes agent input.
        armed=not _is_cancel_job(job)
        if armed:desktop_freeze.controller.begin_job()
        try:
            return _execute_claim_locked(origin,key,root,stats,allow_tests,exec_config,job,lease,lane,deliver)
        finally:
            if armed:desktop_freeze.controller.end_job()
            with lane_running_lock:lane_running.pop(lane,None)
            if live is not None:live.send_idle(lane)

def _execute_claim_locked(origin,key,root,stats,allow_tests,exec_config,job,lease,lane,deliver):
    global interactive_until
    action=job.get('action','unknown')
    defaults={'device_info':'بررسی وضعیت و مشخصات ماشین مجازی','list_files':'خواندن فهرست فایل‌های پوشه کار','read_text':'خواندن متن یک فایل مشخص','write_text':'نوشتن متن در فایل مشخص‌شده','run_tests':'اجرای تست‌های پروژه داخل ماشین مجازی','exec_signed':'اجرای فرمان امضاشده داخل ماشین مجازی','desktop_signed':'کنترل دسکتاپ و گرفتن اسکرین‌شات ماشین مجازی'}
    title=job.get('title') if isinstance(job.get('title'),str) and job['title'].strip() else defaults.get(action,'انجام کار نامشخص داخل ماشین مجازی')
    if action in ('exec_signed','desktop_signed'):
        try:
            payload_obj=json.loads(job.get('payload',''))
            signed_title=payload_obj.get('title')
            if isinstance(signed_title,str) and signed_title.strip():title=signed_title.strip()
            else:
                fast_titles={'list_windows':'خواندن فهرست پنجره‌های باز ماشین مجازی','window_state':'خواندن وضعیت و ساختار یک پنجره ماشین مجازی','element_action':'انجام عمل روی یک المان پنجره ماشین مجازی','run_steps':'اجرای دسته حرکت روی دسکتاپ ماشین مجازی'}
                if payload_obj.get('kind') in fast_titles:title=fast_titles[payload_obj['kind']]
        except (ValueError,AttributeError):pass
    if action not in defaults:action='unknown'
    identity=hashlib.sha256(json.dumps(job,sort_keys=True,ensure_ascii=True,separators=(',',':')).encode('ascii')).hexdigest()
    with pending_lock:cached=stats.pending_results.get(job['id'])
    started=time.monotonic();cancel_event=threading.Event()
    with active_lock:active_jobs[job['id']]=cancel_event
    try:
        if cached:
            if cached[0]!=identity:raise ValueError('job identity mismatch')
            output=cached[1];succeeded=output.get('ok') is True
            stats.event('info','ارسال مجدد نتیجه: '+title)
        else:
            with pending_lock:
                if len(stats.pending_results)>=128:raise ValueError('too many unresolved results')
            stats.event('info','شروع: '+title)
            try:
                if action in ('exec_signed','desktop_signed'):
                    if not exec_config or not exec_config.get('enabled'):raise WorkerError('signed execution disabled')
                    if set(job) not in ({'id','action','payload','signature'},{'id','action','payload','signature','title'}):raise WorkerError('invalid execution job')
                    db=_signed_db(stats)
                    try:
                        if action=='exec_signed':
                            output=signed_exec.execute(db,job,exec_config['public'],exec_config['recipient'],cancel_event=cancel_event,runner=lambda a,c,t,stdin='',env=None,cancel_event=None:signed_exec.run_process(a,c,t,stdin=stdin,env=env,cancel_event=cancel_event))
                        else:
                            def handler(obj):
                                global interactive_until
                                if obj['kind']=='cancel':
                                    target=obj['target_job_id']
                                    with active_lock:event=active_jobs.get(target)
                                    if event is not None:event.set()
                                    return {'cancel_target':target,'active':event is not None}
                                interactive_until=time.monotonic()+120
                                if obj['kind']=='desktop':
                                    import desktop_input
                                    return desktop_input.perform(obj['actions'],screenshot=obj['screenshot'],region=obj['region'],max_width=obj['max_width'],unchanged_since=obj.get('unchanged_since'),settings=settings_store.get(),cancel_event=cancel_event)
                                if obj['kind'] in ('list_windows','window_state','element_action','run_steps'):
                                    import desktop_fast
                                    return desktop_fast.handle(obj,settings=settings_store.get(),cancel_event=cancel_event)
                                raise ValueError('invalid control kind')
                            output=signed_exec.execute_control(db,job,exec_config['public'],exec_config['recipient'],handler)
                    finally:db.close()
                else:
                    result=execute(root,job,allow_tests=allow_tests,cancel_event=cancel_event)
                    if action=='device_info' and exec_config:
                        result['worker_instance_id']=exec_config['recipient']
                        result['signed_exec_enabled']=bool(exec_config.get('enabled'))
                        result['control_lane']=True
                        result['live_enabled']=bool(exec_config.get('live_enabled',True))
                        result['live_connected']=bool(live is not None and live.connected.is_set())
                        result['freeze_enabled']=bool(settings_store.get().get('freeze_enabled',True))
                        result['frozen']=bool(desktop_freeze.controller.frozen)
                        result['freeze_hook_error']=desktop_freeze.controller.hook_error
                    output={'ok':True,'data':result}
                succeeded=output.get('ok') is True
            except (WorkerError,OSError,ValueError,TypeError):
                output={'ok':False,'error':'workspace operation failed'};succeeded=False
            _emit_health(output,round((time.monotonic()-started)*1000))
            # Screenshots must not be retained for result resend.
            if action!='desktop_signed':
                with pending_lock:stats.pending_results[job['id']]=(identity,output)
        cancelled=cancel_event.is_set()
        delivery_error=None
        try:
            if deliver is not None:deliver(output)
            else:send(origin,key,'/lab/v1/result',{'id':job['id'],'lease_id':lease,'result':output},stats)
        except HTTPError as e:
            if not cancelled:delivery_error=e
            # Server already recorded the cancellation; do not retry forever.
        except Exception as e:
            if not cancelled:delivery_error=e
        if delivery_error is None:
            with pending_lock:stats.pending_results.pop(job['id'],None)
        elapsed=max(0,round(time.monotonic()-started))
        # Always close the GUI job row, even if result delivery failed and
        # will be resent later; otherwise the banner timer runs forever.
        if cancelled:
            stats.event('error','لغو شد: '+title+f' ({elapsed} ثانیه)')
        else:
            done=succeeded and delivery_error is None
            stats.event('success' if done else 'error',('انجام شد: ' if done else 'ناموفق بود: ')+title+f' ({elapsed} ثانیه)')
        if delivery_error is not None:raise delivery_error
        return True
    finally:
        with active_lock:
            if active_jobs.get(job['id']) is cancel_event:del active_jobs[job['id']]

def live_deliver(origin,key,stats,job,lease):
    # Result over the live connection (screenshots binary); on any
    # failure fall back to the HTTP result endpoint with the same lease.
    # The server resolves unknown->done on that late delivery and treats
    # a duplicate as a no-op, so this can never rerun the job.
    def deliver(output):
        if live is not None and live.send_result(job['id'],lease,output):
            try:stats.traffic(0,len(json.dumps(output,ensure_ascii=False).encode('utf-8')))
            except Exception:pass
            emit('contact')
            return
        send(origin,key,'/lab/v1/result',{'id':job['id'],'lease_id':lease,'result':output},stats)
    return deliver

def live_executor(lane,origin,key,root,stats,allow_tests,exec_config):
    while not stop.is_set():
        try:job,lease=live_queues[lane].get(timeout=1)
        except queue_module.Empty:continue
        if live is not None:live.send_started(job['id'])
        try:
            execute_claim(origin,key,root,stats,allow_tests,exec_config,job,lease,lane,
                          deliver=live_deliver(origin,key,stats,job,lease))
        except Exception:
            # Row already closed by execute_claim; the job is unknown on
            # the server if delivery failed, never rerun automatically.
            pass

def listen():
    global latest_sample
    for line in sys.stdin:
        if len(line)>16384:continue
        try:
            message=json.loads(line);command=message.get('command')
            if command=='stop':stop.set();sample_ready.set();return
            if command=='reload_settings':
                settings_store.reload();desktop_freeze.controller.set_enabled(bool(settings_store.get().get('freeze_enabled',True)));emit('settings_reloaded',**settings_store.get())
            if command=='freeze_resume':
                desktop_freeze.controller.resume('button')
            if command=='adapter_sample':
                with sample_lock:latest_sample=message
                sample_ready.set()
        except (ValueError,AttributeError):pass
    stop.set();sample_ready.set()

def take_sample():
    global latest_sample
    with sample_lock:
        value=latest_sample;latest_sample=None
    return value

def network_monitor(db_path,adapter):
    try:
        stats=Stats(db_path)
        try:
            stats.adapter_snapshot(adapter)
            while True:
                sample_ready.wait(1);sample_ready.clear()
                sample=take_sample()
                if sample is not None:stats.adapter_sample(sample,adapter)
                if stop.is_set():break
        finally:stats.close()
    except Exception:
        emit('adapter_error')

def probe_mcp(origin):
    # An unauthenticated 401 with the expected JSON proves only that the lab MCP
    # endpoint answers, not that Notion is connected or its credentials work.
    request=Request(origin+'/mcp',headers={'Accept':'application/json'},method='GET')
    try:
        with build_opener(NoRedirect()).open(request,timeout=5) as response:
            response.read(1025)
        return False
    except HTTPError as error:
        try:
            if error.code!=401:return False
            raw=error.read(1025)
            return len(raw)<=1024 and json.loads(raw.decode('utf-8'))=={'error':'unauthorized'}
        except (ValueError,UnicodeError,OSError):return False
        finally:error.close()
    except (OSError,ValueError):return False

def mcp_monitor(origin):
    while not stop.is_set():
        available=probe_mcp(origin)
        if stop.is_set():break
        emit('mcp_status',value='available' if available else 'unavailable')
        stop.wait(15)

def run(config,require_vm=True):
    origin=base_url(config['origin']); key=bytes.fromhex(config['key'])
    if len(key)!=32:raise ValueError('invalid key length')
    root=Path(config['workspace']).resolve(strict=True)
    if not root.is_dir() or root==Path(root.anchor):raise ValueError('invalid workspace')
    if require_vm and not looks_like_windows_vm():raise ValueError('VM not detected')
    state=Path(config['state']).resolve();state.mkdir(parents=True,exist_ok=True)
    installed=Path(__file__).resolve().parent.parent
    if root==state or state.is_relative_to(root) or root==installed or installed.is_relative_to(root) or root.is_relative_to(installed):
        raise ValueError('workspace overlaps protected program or settings')
    global settings_store;settings_store=worker_settings.SettingsStore(state)
    recipient=config.get('recipient','')
    if not isinstance(recipient,str) or not signed_exec._ID.fullmatch(recipient):raise ValueError('invalid installation identity')
    exec_config={'recipient':recipient,'enabled':bool(config.get('allow_signed_exec',False))}
    if exec_config['enabled']:
        public_path=state/'controller-public.json'
        exec_config['public']=json.loads(public_path.read_text(encoding='utf-8'))
    global live
    live_enabled=bool(config.get('live_enabled',True))
    exec_config['live_enabled']=live_enabled
    adapter=config.get('network_adapter','');stats=Stats(state/'worker-history.sqlite3');stats.snapshot();stats.event('info','ورکر شروع شد؛ منتظر اتصال')
    def on_freeze_change(frozen):
        emit('freeze',value=bool(frozen))
        stats.event('error' if frozen else 'success','متوقف شد، کنترل دست توست؛ برای ادامه دکمه ادامه بده را بزن' if frozen else 'کنترل به ورکر برگشت؛ ادامه کار ممکن است')
    desktop_freeze.configure(enabled=bool(settings_store.get().get('freeze_enabled',True)),on_change=on_freeze_change)
    if desktop_freeze.controller.hook_error:stats.event('error','هوک توقف فوری فعال نشد؛ کلیک مالک کار را متوقف نمی‌کند')
    network=threading.Thread(target=network_monitor,args=(state/'worker-history.sqlite3',adapter),daemon=True);network.start()
    mcp=threading.Thread(target=mcp_monitor,args=(origin,),daemon=True);mcp.start()
    if exec_config['enabled']:stats.event('info','اجرای امضاشده توسط کنترلگر مورد اعتماد فعال است')
    emit('status',value='connecting')
    if live_enabled:
        def on_live_state(connected):
            if connected:
                emit('contact');emit('status',value='connected')
                stats.event('success','اتصال زنده برقرار شد')
            elif not stop.is_set():
                stats.event('error','اتصال زنده قطع شد؛ صف پشتیبان فعال است')
        live=live_client.LiveClient(
            origin,key,recipient,
            on_job=lambda job,lease,lane:live_queues[lane].put((job,lease)),
            busy_lanes=busy_lanes,on_state=on_live_state,
            on_ping=lambda snap:emit('ping',**snap))
        for lane in ('normal','control'):
            threading.Thread(target=live_executor,args=(lane,origin,key,root,stats,bool(config.get('allow_tests',False)),exec_config),daemon=True).start()
        threading.Thread(target=live.run_forever,args=(stop,),daemon=True).start()
        def live_contact():
            while not stop.wait(10):
                if live is not None and live.connected.is_set():emit('contact')
        threading.Thread(target=live_contact,daemon=True).start()
    def loop(lane):
        connected=False
        while not stop.is_set():
            if live is not None and live.connected.is_set():
                # Live channel is dispatching; polling would only race it.
                connected=True;stop.wait(0.25);continue
            try:
                did=serve_once(origin,key,root,stats,bool(config.get('allow_tests',False)),exec_config,lane=lane)
                if lane=='normal' and not connected:
                    connected=True;stats.event('success','اتصال به درگاه برقرار شد');emit('status',value='connected')
                if lane=='control':
                    delay=0.1 if did else 0.5 if time.monotonic()<interactive_until else 1
                else:
                    delay=0.2 if did else 2
                stop.wait(delay)
            except Exception as e:
                if lane=='normal':
                    if connected or not getattr(run,'_reported_initial_error',False):
                        connected=False;run._reported_initial_error=True
                        status=('HTTP '+str(e.code)) if isinstance(e,HTTPError) else type(e).__name__
                        stats.event('error','اتصال یا کار ناموفق؛ تلاش مجدد ('+status+')');emit('status',value='retrying')
                    stop.wait(5)
                else:
                    # Old relay without the control lane: back off, normal lane keeps working.
                    stop.wait(30 if isinstance(e,HTTPError) and e.code==400 else 5)
    normal=threading.Thread(target=loop,args=('normal',),daemon=True);normal.start()
    control=threading.Thread(target=loop,args=('control',),daemon=True);control.start()
    try:
        while not stop.is_set():stop.wait(1)
    finally:
        stop.set();sample_ready.set();desktop_freeze.shutdown();network.join(timeout=5);mcp.join(timeout=6)
        stats.event('info','ورکر متوقف شد');emit('status',value='stopped');stats.close()

def main():
    try:
        line=sys.stdin.readline()
        if len(line)>16384:raise ValueError('configuration too large')
        config=json.loads(line)
        if len(sys.argv)>1 and sys.argv[1]=='--history':
            state=Path(config['state']).resolve();state.mkdir(parents=True,exist_ok=True)
            stats=Stats(state/'worker-history.sqlite3')
            try: stats.snapshot();stats.adapter_snapshot(config.get('network_adapter',''))
            finally: stats.close()
            return 0
        threading.Thread(target=listen,daemon=True).start()
        run(config)
    except Exception as e:
        emit('fatal',message='تنظیمات یا اجرای ورکر ناموفق بود: '+type(e).__name__)
        return 1
    return 0
if __name__=='__main__':raise SystemExit(main())
