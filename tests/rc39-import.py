"""Alternating identical capture import benchmark (5 runs/version, W2UI test double)."""
from pathlib import Path
import subprocess,sys,json,statistics,argparse
root=Path(__file__).resolve().parents[1]
ap=argparse.ArgumentParser();ap.add_argument('--baseline',type=Path,required=True);ap.add_argument('--runs',type=int,default=5);a=ap.parse_args()
results=[]
for i in range(a.runs):
 for v,path in ([('RC38',a.baseline),('RC39',root/'index.html')] if i%2==0 else [('RC39',root/'index.html'),('RC38',a.baseline)]):
  p=subprocess.run([sys.executable,str(root/'tests/syslog-load.py'),'--html',str(path),'--count','380000','--frame-size','510'],capture_output=True,text=True,check=True)
  r=json.loads(p.stdout.strip().splitlines()[-1]);r.update(version=v,run=i+1);results.append(r)
  print(v,i+1,r['load']['totalMs'],r['analysis'],flush=True)
  (root/'tests/results/rc39-import.json').write_text(json.dumps(results,indent=2)+'\n')
for v in ['RC38','RC39']:
 rs=[r for r in results if r['version']==v];print(v,'MEDIAN',statistics.median(r['load']['totalMs'] for r in rs),'analysis',statistics.median(r['load']['pluginMs'] for r in rs),flush=True)
