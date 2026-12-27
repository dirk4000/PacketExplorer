#!/usr/bin/env python3
"""Embed locally supplied, version-pinned W2UI distribution assets.
No downloads. The offline edition supports Compiled IR and trusted JS; Wasmoon is disabled.
The caller must supply authentic upstream assets and their applicable license text.
"""
from pathlib import Path
import argparse, base64, hashlib, re
ROOT=Path(__file__).resolve().parents[1]
JS_URL='https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js'
CSS_URL='https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css'
def build(source,js,css,license_text):
    if not js or not css or not license_text.strip(): raise ValueError('W2UI JS, CSS and license text are required')
    if max(len(js),len(css))>8*1024*1024 or len(license_text)>256*1024: raise ValueError('Unexpected dependency size')
    if b'w2ui 2.0.0' not in js[:2048].lower() or b'w2grid' not in js: raise ValueError('Expected upstream W2UI 2.0.0 ES module')
    # The official bundle is expected to be self-contained. Reject unresolved CSS URLs.
    for match in re.finditer(rb'url\(\s*[\"\']?([^\)\"\']+)',css,re.I):
        value=match.group(1).strip().lower()
        if not (value.startswith(b'data:') or value.startswith(b'#')): raise ValueError('External/relative CSS resource must be embedded first: '+str(value[:160]))
    if any(source.count(x)!=1 for x in [JS_URL,CSS_URL,'const PS_OFFLINE_BUILD=false;']): raise ValueError('Unexpected PacketExplorer source format')
    def uri(mime,b): return 'data:'+mime+';base64,'+base64.b64encode(b).decode('ascii')
    source=source.replace(JS_URL,uri('text/javascript',js)).replace(CSS_URL,uri('text/css',css)).replace('const PS_OFFLINE_BUILD=false;','const PS_OFFLINE_BUILD=true;')
    source=re.sub(r'<script id="wasmoonEmbedded(?:JS|WASM)"[^>]*>[^<]*</script>', '', source)
    source=source.replace(' · Capture Analyzer</title>',' · Offline · Capture Analyzer</title>')
    license_html=license_text.decode('utf-8').replace('</','&lt;/')
    notice='\n<!-- Locally supplied W2UI 2.0.0. SHA-256 JS '+hashlib.sha256(js).hexdigest()+'; CSS '+hashlib.sha256(css).hexdigest()+'. -->\n<script type="text/plain" id="w2uiLicense">'+license_html+'</script>\n'
    return source.replace('</head>',notice+'</head>',1)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--js',type=Path,required=True);p.add_argument('--css',type=Path,required=True);p.add_argument('--license',type=Path,required=True);p.add_argument('--source',type=Path,default=ROOT/'index.html');p.add_argument('--out',type=Path,default=ROOT/'PacketExplorer-offline.html');a=p.parse_args();a.out.write_text(build(a.source.read_text(encoding='utf-8'),a.js.read_bytes(),a.css.read_bytes(),a.license.read_bytes()),encoding='utf-8');print('Wrote',a.out, a.out.stat().st_size,'bytes. Verify actual offline browser operation and licensing before distribution.')
if __name__=='__main__':main()
