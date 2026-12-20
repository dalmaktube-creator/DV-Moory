"""Build the desktop-worker payload.

Without a controller public key this is a CI-only payload with a fake key:
never deploy it. Pass a real RSA3072 public key JSON (only the public half)
via --controller-public-key-json or the MOORY_CONTROLLER_PUBLIC_KEY_JSON
environment variable to build a real installer payload. The environment
variable form keeps the key out of shell command lines in CI.
"""
import argparse,base64,hashlib,json,os,re,urllib.request
from pathlib import Path,PurePosixPath
from zipfile import ZipFile,ZIP_DEFLATED

FAKE_PUBLIC={'algorithm':'RSA3072-PKCS1v15-SHA256','n':'a'*768,'e':65537}

def _unique_pairs(pairs):
 obj={}
 for key,value in pairs:
  if key in obj:raise ValueError('duplicate JSON field')
  obj[key]=value
 return obj

def parse_public_key(text):
 """Validate a real controller public key; reject the fake CI shape."""
 try:public=json.loads(text,object_pairs_hook=_unique_pairs)
 except (ValueError,RecursionError):raise SystemExit('controller public key is not valid JSON') from None
 if not isinstance(public,dict) or set(public)!={'algorithm','n','e'}:raise SystemExit('controller public key must contain exactly algorithm, n and e')
 n=public['n']
 if public['algorithm']!='RSA3072-PKCS1v15-SHA256' or public['e']!=65537 or not isinstance(n,str) or not re.fullmatch(r'[0-9a-fA-F]{768}',n):
  raise SystemExit('controller public key must be RSA3072-PKCS1v15-SHA256 with e=65537 and a 768-hex-digit modulus')
 modulus=int(n,16)
 # A real RSA-3072 modulus is odd with its top bit set; the fake CI key is not.
 if modulus.bit_length()!=3072 or modulus%2==0:raise SystemExit('controller public key modulus is not a real RSA3072 modulus')
 return {'algorithm':public['algorithm'],'n':n.lower(),'e':65537}

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--controller-public-key-json',default=os.environ.get('MOORY_CONTROLLER_PUBLIC_KEY_JSON',''),
                     help='real controller PUBLIC key JSON; defaults to MOORY_CONTROLLER_PUBLIC_KEY_JSON, otherwise a fake CI-only key is used')
 args=parser.parse_args()
 public=parse_public_key(args.controller_public_key_json) if args.controller_public_key_json else FAKE_PUBLIC
 base=Path(__file__).resolve().parents[1];nupkg=base/'ci'/'python.nupkg'
 (base/'app'/'worker-icon.ico').write_bytes(base64.b64decode((base/'app'/'worker-icon.b64').read_text()))
 url='https://api.nuget.org/v3-flatcontainer/python/3.13.11/python.3.13.11.nupkg'
 with urllib.request.urlopen(url,timeout=120) as r,nupkg.open('wb') as out:
  while True:
   chunk=r.read(1048576)
   if not chunk:break
   out.write(chunk)
 if hashlib.sha256(nupkg.read_bytes()).hexdigest()!='56060654f7a552992cf27f64ac427001446f2c3f15b6acb41b1b8f38a75b5403':raise SystemExit('Python package hash mismatch')
 files=['lab-worker/desktop_agent.py','lab-worker/worker.py','lab-worker/worker_core.py','lab-worker/process_job.py','lab-worker/signed_exec.py','lab-worker/desktop_input.py','lab-worker/desktop_fast.py','lab-worker/live_client.py','lab-worker/worker_settings.py','lab-worker/desktop_freeze.py','src/moory/lab_protocol.py','src/moory/__init__.py']
 with ZipFile(nupkg) as package,ZipFile(base/'app'/'payload.zip','w',ZIP_DEFLATED) as payload:
  for info in package.infolist():
   if not info.filename.startswith('tools/') or info.is_dir():continue
   path=PurePosixPath(info.filename).relative_to('tools')
   if '..' in path.parts or path.is_absolute():raise SystemExit('invalid archive path')
   payload.writestr('runtime/'+str(path),package.read(info))
  for f in files:payload.write(base/'source'/f,f)
  payload.writestr('lab-worker/controller-public.json',json.dumps(public))
 if public is FAKE_PUBLIC:
  print('WARNING: CI payload prepared with a FAKE test-only public key; do not distribute or deploy')
 else:
  fingerprint=hashlib.sha256(json.dumps(public).encode()).hexdigest()[:24]
  print('Real installer payload prepared for controller public key fingerprint '+fingerprint)

if __name__=='__main__':main()
