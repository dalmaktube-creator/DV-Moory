"""CI-only reproducible payload. Public key is fake; never deploy CI builds."""
from pathlib import Path,PurePosixPath
from zipfile import ZipFile,ZIP_DEFLATED
import hashlib,json,urllib.request,base64
base=Path(__file__).resolve().parents[1];nupkg=base/'ci'/'python.nupkg'
(base/'app'/'worker-icon.ico').write_bytes(base64.b64decode((base/'app'/'worker-icon.b64').read_text()))
url='https://api.nuget.org/v3-flatcontainer/python/3.13.11/python.3.13.11.nupkg'
with urllib.request.urlopen(url,timeout=120) as r,nupkg.open('wb') as out:
 while True:
  chunk=r.read(1048576)
  if not chunk:break
  out.write(chunk)
if hashlib.sha256(nupkg.read_bytes()).hexdigest()!='56060654f7a552992cf27f64ac427001446f2c3f15b6acb41b1b8f38a75b5403':raise SystemExit('Python package hash mismatch')
files=['lab-worker/desktop_agent.py','lab-worker/worker.py','lab-worker/worker_core.py','lab-worker/process_job.py','lab-worker/signed_exec.py','src/moory/lab_protocol.py','src/moory/__init__.py']
with ZipFile(nupkg) as package,ZipFile(base/'app'/'payload.zip','w',ZIP_DEFLATED) as payload:
 for info in package.infolist():
  if not info.filename.startswith('tools/') or info.is_dir():continue
  path=PurePosixPath(info.filename).relative_to('tools')
  if '..' in path.parts or path.is_absolute():raise SystemExit('invalid archive path')
  payload.writestr('runtime/'+str(path),package.read(info))
 for f in files:payload.write(base/'source'/f,f)
 # Invalid test-only public modulus. This CI artifact must never be released.
 payload.writestr('lab-worker/controller-public.json',json.dumps({'algorithm':'RSA3072-PKCS1v15-SHA256','n':'a'*768,'e':65537}))
print('CI payload prepared; test-only key, do not distribute')
