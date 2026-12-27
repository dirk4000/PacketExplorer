"""Measure all Node regression commands with opt-in V8 precise coverage.
Separate from normal qualification so instrumentation does not skew timings."""
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import argparse, json, os, re, shlex, subprocess, sys
from release_integrity import build_identity
root=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser();a.add_argument('--out',type=Path,required=True);a.add_argument('--jobs',type=int,default=4);args=a.parse_args()
out=args.out.resolve();out.mkdir(parents=True,exist_ok=False)
identity=build_identity(root);(out/'identity.json').write_text(json.dumps(identity))
commands=re.findall(r'^\s*- run: (node .*)$',(root/'.github/workflows/test.yml').read_text(),re.M)
if not commands:raise SystemExit('No Node regression commands')
def run(task):
 i,cmd=task;dest=out/f'{i:03d}.json';log=out/f'{i:03d}.log'
 env={**os.environ,'PE_COVERAGE_OUTPUT':str(dest)}
 try:
  with log.open('wb') as f:r=subprocess.run(['node','--import','./tools/coverage-preload.mjs',*shlex.split(cmd)[1:]],cwd=root,env=env,stdout=f,stderr=subprocess.STDOUT,timeout=300)
  ok=r.returncode==0 and dest.is_file()
 except subprocess.TimeoutExpired:ok=False
 print('PASS' if ok else 'FAIL',cmd,flush=True)
 return {'command':cmd,'snapshot':dest.name,'status':'PASS' if ok else 'FAIL'}
with ThreadPoolExecutor(max_workers=args.jobs) as pool:results=list(pool.map(run,enumerate(commands,1)))
(out/'runs.json').write_text(json.dumps(results,indent=2))
if not all(r['status']=='PASS' for r in results):sys.exit(1)
if build_identity(root)!=identity:raise SystemExit('Source/test suite changed during coverage measurement')
sys.exit(subprocess.run(['node','--expose-internals','tools/coverage-report.mjs',str(out)],cwd=root).returncode)
