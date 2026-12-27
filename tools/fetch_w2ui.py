#!/usr/bin/env python3
"""Fetch pinned upstream npm package. No package code is executed.
Requires network access; resulting assets still require notice review.
"""
import argparse, json, shutil, subprocess, tarfile, tempfile, hashlib
from pathlib import Path
from build_offline import build
root=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,required=True);p.add_argument('--assets',type=Path,required=True);a=p.parse_args()
npm=shutil.which('npm.cmd') or shutil.which('npm');assert npm,'npm is required'
with tempfile.TemporaryDirectory() as td:
 r=subprocess.run([npm,'pack','w2ui@2.0.0','--ignore-scripts','--json'],cwd=td,check=True,capture_output=True,text=True,encoding='utf-8');info=json.loads(r.stdout)[0]
 assert info['version']=='2.0.0',info
 archive=Path(td)/Path(info['filename']).name
 with tarfile.open(archive,'r:gz') as t:
  files={m.name:m for m in t.getmembers() if m.isfile()}
  def read(name):
   candidates=[m for n,m in files.items() if n.rsplit('/',1)[-1].lower()==name.lower()]
   if len(candidates)!=1 or candidates[0].size>8*1024*1024:raise ValueError(f'Expected one bounded npm asset: {name}')
   return t.extractfile(candidates[0]).read()
  js=read('w2ui-2.0.es6.min.js');css=read('w2ui-2.0.min.css')
  licenses=[m for n,m in files.items() if n.count('/')==1 and n.rsplit('/',1)[-1].lower().startswith('license')]
  if not licenses:raise ValueError('Missing upstream package license')
  notice=b'\n\n'.join(t.extractfile(m).read() for m in licenses if m.size<256*1024)
  a.assets.mkdir(parents=True,exist_ok=True)
  assets={'w2ui-2.0.es6.min.js':js,'w2ui-2.0.min.css':css,'LICENSE.txt':notice}
  for name,data in assets.items():(a.assets/name).write_bytes(data)
  (a.assets/'provenance.json').write_text(json.dumps({'package':'w2ui@2.0.0','npm_integrity':info.get('integrity'),'sha256':{k:hashlib.sha256(v).hexdigest() for k,v in assets.items()}},indent=2),encoding='utf-8')
  a.out.parent.mkdir(parents=True,exist_ok=True);a.out.write_text(build((root/'index.html').read_text(encoding='utf-8'),js,css,notice),encoding='utf-8')
print('Offline candidate built from npm assets; run real browser and license gates before distributing.')
