/** Compare the existing independent raw-wire oracle on the complete shipped corpus. */
import fs from 'node:fs';import assert from 'node:assert/strict';import {inspectCapture} from '../tools/validate-capture.mjs';
const root=new URL('../',import.meta.url),html=fs.readFileSync(new URL('index.html',root),'utf8'),mod=html.split('<script type="module">')[1].split('</script>')[0];
const readZip=new Function('file',mod.slice(mod.indexOf('const zipLimit='),mod.indexOf('async function zipWrite('))+'\nreturn zipRead(file)');
const baseline=JSON.parse(fs.readFileSync(new URL('tests/qa-capture-baseline-rc133.json',root))),archives=new Map(),fields={};let frames=0,checked=0,issues=0,covered=0;const failures=[];
for(const [name,meta] of Object.entries(baseline)){
 let b;if(name.includes('!')){const [archive,member]=name.split('!');if(!archives.has(archive))archives.set(archive,await readZip(new Blob([fs.readFileSync(new URL(archive,root))])));b=archives.get(archive).get(member)}else b=fs.readFileSync(new URL(name,root));
 const r=inspectCapture(b);assert.equal(r.frames.length,meta.count,name);assert(!r.wire.limited,name);frames+=r.frames.length;checked+=r.wire.checked;issues+=r.wire.issueCount;if(r.wire.checked)covered++;
 for(const [k,v] of Object.entries(r.wire.countByField))fields[k]=(fields[k]||0)+v;
 if(r.wire.issueCount)failures.push({name,count:r.wire.issueCount,examples:r.wire.issues.slice(0,8)});
}
console.log('QA wire corpus',JSON.stringify({captures:Object.keys(baseline).length,frames,covered,checked,fields,issues,failures}));
assert.equal(issues,0,'wire oracle discrepancies: investigate, do not suppress');
assert(checked>100000&&covered>70);
