#!/usr/bin/env python3
"""Fetch pinned upstream npm package. No package code is executed.
Requires network access or a populated npm cache.
"""
import argparse, base64, json, shutil, subprocess, tarfile, tempfile, hashlib
from pathlib import Path
from build_offline import build
root=Path(__file__).resolve().parents[1]
PACKAGE_INTEGRITY='sha512-oMvLitt2jMholqCpX0mDZ0b70ITjlLpfV56gswk7/cD2oPmlibV+DqcizESSs3+t5VJHiG0Xlcb23e4AoCN1Qw=='
LICENSE_SOURCE='https://github.com/vitmalina/w2ui/blob/2.0.0/license.txt'
LICENSE_SHA256='debda73332616640468024b746cf9dda32823c6ca215cc0d4fdd29ea874d5f6f'
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,required=True);p.add_argument('--assets',type=Path,required=True);a=p.parse_args()
npm=shutil.which('npm.cmd') or shutil.which('npm');assert npm,'npm is required'
with tempfile.TemporaryDirectory() as td:
 r=subprocess.run([npm,'pack','w2ui@2.0.0','--ignore-scripts','--json'],cwd=td,check=True,capture_output=True,text=True,encoding='utf-8');info=json.loads(r.stdout)[0]
 assert info['version']=='2.0.0',info
 archive=Path(td)/Path(info['filename']).name
 integrity='sha512-'+base64.b64encode(hashlib.sha512(archive.read_bytes()).digest()).decode('ascii')
 if integrity!=PACKAGE_INTEGRITY or info.get('integrity')!=integrity:
  raise ValueError('W2UI 2.0.0 npm archive integrity mismatch')
 # The pinned npm archive omits the license file shipped in the upstream tag.
 notice=(root/'W2UI-NOTICES.txt').read_bytes()
 if hashlib.sha256(notice).hexdigest()!=LICENSE_SHA256:
  raise ValueError('W2UI 2.0.0 license digest mismatch')
 with tarfile.open(archive,'r:gz') as t:
  files={m.name:m for m in t.getmembers() if m.isfile()}
  def read(name):
   candidates=[m for n,m in files.items() if n.rsplit('/',1)[-1].lower()==name.lower()]
   if len(candidates)!=1 or candidates[0].size>8*1024*1024:raise ValueError(f'Expected one bounded npm asset: {name}')
   return t.extractfile(candidates[0]).read()
  js=read('w2ui-2.0.es6.min.js');css=read('w2ui-2.0.min.css')
  a.assets.mkdir(parents=True,exist_ok=True)
  assets={'w2ui-2.0.es6.min.js':js,'w2ui-2.0.min.css':css,'LICENSE.txt':notice}
  for name,data in assets.items():(a.assets/name).write_bytes(data)
  (a.assets/'provenance.json').write_text(json.dumps({'package':'w2ui@2.0.0','npm_integrity':integrity,'license_source':LICENSE_SOURCE,'sha256':{k:hashlib.sha256(v).hexdigest() for k,v in assets.items()}},indent=2),encoding='utf-8')
  a.out.parent.mkdir(parents=True,exist_ok=True);a.out.write_text(build((root/'index.html').read_text(encoding='utf-8'),js,css,notice),encoding='utf-8')
print('Offline candidate built from npm assets; run real browser and license gates before distributing.')
