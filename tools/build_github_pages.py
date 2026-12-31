"""Build a static GitHub Pages review artifact; never publish or overwrite a directory."""
from pathlib import Path
import argparse, html, os, re, shutil, subprocess, tempfile
root=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser(description=__doc__);a.add_argument('--out',type=Path,required=True);args=a.parse_args();out=args.out.resolve()
if out.exists():raise SystemExit('Output directory already exists; choose a fresh path')
pandoc=shutil.which('pandoc')
if not pandoc:raise SystemExit('Pandoc is required to render the Markdown guides')
# Avoid recursive output if caller chooses a source subtree.
for sub in ('docs','examples','tools','tests'):
    if out.is_relative_to(root/sub):raise SystemExit('Output must not be inside an input directory')
out.mkdir(parents=True)
shutil.copy2(root/'index.html',out/'analyzer.html')
shutil.copytree(root/'dist',out/'dist')
shutil.copytree(root/'docs',out/'docs');shutil.copytree(root/'docs'/'images',out/'images')
shutil.copytree(root/'examples',out/'examples',ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
for src in root.glob('*.md'):shutil.copy2(src,out/src.name)
for name in ('LICENSE.txt','WASMOON-NOTICES.txt','W2UI-NOTICES.txt'):shutil.copy2(root/name,out/name)
# The training course uses one published synthetic test fixture.
training_capture = Path('tests/fixtures/rc105/opcua-sdus.pcap')
(out/training_capture).parent.mkdir(parents=True,exist_ok=True)
shutil.copy2(root/training_capture,out/training_capture)
# Only include explicitly referenced public historical test reports.
for name in ('rc2-node.txt','rc2-browser.txt','rc91-regression.txt','rc92-regression.txt','rc92-ui.txt','rc92-browser.txt','rc93-regression.txt','rc93-ui.txt','rc93-browser.txt','rc94-regression.txt','rc94-wire-validation.txt','rc94-reference-unavailable.json','rc95-regression.txt','rc95-filter-benchmark.txt','rc96-regression.txt','rc96-browser.txt','rc96-native-lua.txt','rc97-regression.txt','rc98-regression.txt','rc98-external-summary.txt','rc99-regression.txt','rc99-external-summary.txt','rc100-external-summary.txt','rc100-regression.txt','rc101-regression.txt'):
    dst=out/'tests'/'results'/name; dst.parent.mkdir(parents=True,exist_ok=True)
    src=root/'tests'/'results'/name
    if src.is_file():shutil.copy2(src,dst)
(out/'.nojekyll').touch();shutil.copy2(root/'LICENSE-DECISION.md',out/'LICENSE-DECISION.md')
# Render all guides with relative links to corresponding HTML documents. Retain Markdown for source users.
def html_links(s,doc):
    def replace(m):
        href=m.group(1)
        if href.startswith(('http:','https:','mailto:','#','data:')):return m.group(0)
        p,*anchor=href.split('#',1)
        if p.endswith('.md') and (doc.parent/p).is_file():p=p[:-3]+'.html'
        if p and (doc.parent/p).resolve()==(out/'index.html').resolve():p=os.path.relpath(out/'analyzer.html',doc.parent).replace(os.sep,'/')
        return 'href="'+p+('#'+anchor[0] if anchor else '')+'"'
    return re.sub(r'href="([^"\n]+)"',replace,s)
# Landing page is the repository's docs preview, with the analyzer and guides at Pages root.
landing=(root/'docs'/'index.html').read_text(encoding='utf-8')
landing=landing.replace('href="../index.html"','href="analyzer.html"').replace('href="../','href="').replace('href="PUBLISHING.md"','href="docs/PUBLISHING.md"')
# Avoid rewriting the homepage link after building: use a distinct analyzer.html explicit path.
landing=re.sub(r'href="([^"\n]+\.md)"',lambda m:'href="'+m.group(1)[:-3]+'.html"',landing)
(out/'index.html').write_text(landing,encoding='utf-8')
preview=(out/'docs'/'index.html').read_text(encoding='utf-8').replace('href="../index.html"','href="../analyzer.html"')
(out/'docs'/'index.html').write_text(html_links(preview,out/'docs'/'index.html'),encoding='utf-8')
with tempfile.TemporaryDirectory() as tmp:
    header=Path(tmp)/'header.html'
    for md in sorted(out.rglob('*.md')):
        h=md.with_suffix('.html');relative=os.path.relpath(out,md.parent).replace(os.sep,'/');prefix='' if relative=='.' else relative+'/'
        header.write_text(f'<div class="guide-header"><a href="{html.escape(prefix)}index.html">◈ PacketExplorer</a><a href="{html.escape(prefix)}analyzer.html">Open analyzer</a><a href="{html.escape(md.name)}">Markdown source</a></div>',encoding='utf-8')
        title=next((x.lstrip('# ').strip() for x in md.read_text(encoding='utf-8').splitlines() if x.startswith('# ')),md.stem)
        cmd=[pandoc,str(md),'--from=gfm','--to=html5','--standalone','--metadata','title='+title,'--css='+prefix+'docs/guide.css','--include-before-body='+str(header),'--output='+str(h)]
        if md.stat().st_size>10000:cmd.extend(['--toc','--toc-depth=2'])
        subprocess.run(cmd,check=True,stdout=subprocess.DEVNULL)
        rendered=h.read_text(encoding='utf-8')
        # Preserve the header's explicit link to the landing page and Markdown source.
        start=rendered.index('<div class="guide-header">');end=rendered.index('</div>',start)+6
        h.write_text(rendered[:end]+html_links(rendered[end:],h),encoding='utf-8')
print('Built static Pages review artifact at',out,'— no deployment performed')
