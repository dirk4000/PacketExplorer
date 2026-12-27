/** Map one Chromium CDP collection to compact exact-build coverage bitmaps. */
import fs from 'node:fs';import {makeMapper,sourceSections} from './coverage-map.mjs';
const m=makeMapper(sourceSections(fs.readFileSync(new URL('../index.html',import.meta.url),'utf8')));
const data=JSON.parse(fs.readFileSync(0,'utf8'));
for(const s of data)m.add(s.source,s.functions);
process.stdout.write(JSON.stringify(m.snapshot()));
