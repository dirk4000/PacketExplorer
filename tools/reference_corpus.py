"""Run independent installed tshark against the six representative public test captures."""
from pathlib import Path
import argparse, json, os, shutil, subprocess, sys, zipfile
from release_integrity import build_identity
ROOT=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser();a.add_argument('--out',type=Path,required=True);a.add_argument('--tshark',default=None);a.add_argument('--archive',type=Path);args=a.parse_args()
out=args.out.resolve();out.mkdir(parents=True,exist_ok=False)
exe=args.tshark or shutil.which('tshark')
if not exe and os.name=='nt':
    candidate=Path(os.environ.get('ProgramFiles',r'C:\Program Files'))/'Wireshark'/'tshark.exe'
    if candidate.is_file():exe=str(candidate)
names=['opcua-services.pcap','opcua-midstream.pcap','continuous-trdp.pcap','s7comm.pcap','communication-analysis.pcap','industrial-timing.pcap']
report={**build_identity(),'status':'PENDING','captures':[]}
if exe:
    for name in names:
        cmd=['node','tools/validate-capture.mjs',str(ROOT/'tests/fixtures'/name),'--tshark',exe,'--require-reference']
        try:
            r=subprocess.run(cmd,cwd=ROOT,capture_output=True,timeout=300)
            (out/(name+'.json')).write_bytes(r.stdout)
            if r.stderr:
                (out/(name+'.stderr.txt')).write_bytes(r.stderr)
                print(r.stderr.decode('utf-8',errors='replace').rstrip(),file=sys.stderr,flush=True)
            d=json.loads(r.stdout);ref=d['reference']
            row={'capture':name,'sha256':d['sha256'],'frames':d['frameCount'],'wireIssues':d['wire']['issueCount'],'reference':ref['status'],'totals':ref.get('totals',{}),'unresolved':ref.get('unresolved',{}),'adjudications':len(ref.get('adjudications',[])),'unsupported':ref.get('unsupported',[]),'exit':r.returncode}
            if 'diagnostic' in ref:row['diagnostic']=ref['diagnostic']
        except Exception as e:row={'capture':name,'exit':1,'error':str(e)}
        report['captures'].append(row);print(name,'exit',row['exit'],flush=True)
    report['status']='PASS' if all(x['exit']==0 for x in report['captures']) else 'FAIL' if any(x['exit']==1 for x in report['captures']) else 'INCOMPLETE'
else:report['reason']='No installed tshark executable found'
(out/'reference-summary.json').write_text(json.dumps(report,indent=2)+'\n')
if args.archive:
    with zipfile.ZipFile(args.archive.resolve(),'x',compression=zipfile.ZIP_DEFLATED) as z:
        for p in sorted(out.iterdir()):
            if p.is_file():z.write(p,p.name)
    print('Send report:',args.archive.resolve(),flush=True)
print('External reference:',report['status'])
sys.exit(0 if report['status']=='PASS' else 1 if report['status']=='FAIL' else 2)
