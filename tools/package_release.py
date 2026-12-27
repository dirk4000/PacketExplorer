#!/usr/bin/env python3
"""Create a deterministic internal review ZIP and verify its embedded manifest."""
from pathlib import Path
import argparse, zipfile
from release_integrity import ROOT, MANIFEST, sha, package_paths, verify_zip

def package(root,out):
    root=root.resolve();out=out.resolve()
    if out.is_relative_to(root): raise ValueError('Output must be outside source tree')
    if out.exists():raise FileExistsError(out)
    out.parent.mkdir(parents=True,exist_ok=True)
    manifest=[]
    def put(z,name,data):
        info=zipfile.ZipInfo(name,date_time=(2000,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100644<<16
        z.writestr(info,data,compresslevel=6)
    created=False
    try:
        with out.open('xb') as stream:
            created=True
            with zipfile.ZipFile(stream,'w') as z:
                for path,name in package_paths(root):
                    data=path.read_bytes();put(z,name,data);manifest.append(sha(data)+'  '+name)
                put(z,MANIFEST,('\n'.join(manifest)+'\n').encode('utf-8'))
        return verify_zip(out)
    except Exception:
        if created:out.unlink(missing_ok=True)
        raise

def main():
    p=argparse.ArgumentParser(description=__doc__);g=p.add_mutually_exclusive_group(required=True);g.add_argument('--out',type=Path);g.add_argument('--verify',type=Path);a=p.parse_args()
    result=package(ROOT,a.out) if a.out else verify_zip(a.verify)
    print('Verified',result)
if __name__=='__main__':main()
