"""Validate the staged static documentation without requiring a browser."""
from pathlib import Path
from html.parser import HTMLParser
from urllib.parse import urlsplit, unquote
import argparse, hashlib, json, struct
root = Path(__file__).resolve().parents[1]
p = argparse.ArgumentParser(description=__doc__)
p.add_argument('site', type=Path)
site = p.parse_args().site.resolve()
class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.ids = [], set()
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if a.get('id'): self.ids.add(a['id'])
        self.links.extend(a[k] for k in ('href','src') if a.get(k))
pages = {}
for path in site.rglob('*.html'):
    if path == site/'analyzer.html': continue
    page = Page()
    page.feed(path.read_text(encoding='utf-8'))
    pages[path] = page
errors, count = [], 0
for path, page in pages.items():
    for link in page.links:
        u = urlsplit(link)
        if u.scheme or u.netloc: continue
        dest = (path.parent / unquote(u.path)).resolve() if u.path else path
        count += 1
        if not dest.is_relative_to(site) or not dest.exists():
            errors.append(f'{path.relative_to(site)}: {link}')
        elif path == site/'index.html' and u.fragment and dest in pages and unquote(u.fragment) not in pages[dest].ids:
            errors.append(f'{path.relative_to(site)}: missing anchor {link}')
assert not errors, '\n'.join(errors)
assert (site/'analyzer.html').read_bytes() == (root/'index.html').read_bytes()
assert (site/'.nojekyll').is_file()
for name in ('LICENSE.txt','WASMOON-NOTICES.txt'):
    assert (site/name).read_bytes() == (root/name).read_bytes()
assert 'Copyright (c) 2026 Dirk Heinrich' in (site/'LICENSE.txt').read_text(encoding='utf-8')
assert 'analyzer.html' in pages[site/'index.html'].links
assert (site/'examples/topology-demo.pcap').read_bytes() == (root/'examples/topology-demo.pcap').read_bytes()
data = json.loads((site/'images/topology-data.json').read_text(encoding='utf-8'))
assert [(x['packets'], x['nodes'], x['directedLinks']) for x in data['figures']] == [(440,9,11),(416,7,7)]
for f in data['figures']:
    name = f['figure']
    for suffix in ('.png','.svg'):
        original = (root/'docs/images'/f'{name}{suffix}').read_bytes()
        assert (site/'images'/f'{name}{suffix}').read_bytes() == original
        if suffix == '.png':
            assert original[:8] == b'\x89PNG\r\n\x1a\n'
            assert struct.unpack('>II', original[16:24]) == (1840,1060)
course, user_guide = pages[site/'TRAINING.html'], pages[site/'USER-GUIDE.html']
labs = {i for i in course.ids if i.startswith('lab-')}
assert labs == {'lab-capture','lab-topology','lab-timing','lab-transactions','lab-opcua','lab-export','lab-plugins','lab-live','lab-workspace','lab-signals','lab-designer'}
assert all(f'TRAINING.html#{lab}' in user_guide.links for lab in labs)
assert 'USER-GUIDE-HISTORY.html' in user_guide.links
training_images = site/'docs/images/training'
training_provenance = json.loads((training_images/'provenance.json').read_text(encoding='utf-8'))
training_links = {link for link in course.links if link.startswith('docs/images/training/') and link.endswith('.png')}
recorded_links = {f"docs/images/training/{item['file']}" for item in training_provenance['screenshots']}
assert len(training_provenance['screenshots']) == len(recorded_links) == 16
assert training_links == recorded_links
for record in training_provenance['screenshots']:
    image = training_images/record['file']
    assert f"docs/images/training/{image.name}" in course.links
    assert hashlib.sha256(image.read_bytes()).hexdigest() == record['sha256']
training_capture = Path('tests/fixtures/rc105/opcua-sdus.pcap')
assert (site/training_capture).read_bytes() == (root/training_capture).read_bytes()
print(f'Validated {len(pages)} documentation pages, {count} local links, exact app/demo bytes, two graph exports and Pages metadata.')
