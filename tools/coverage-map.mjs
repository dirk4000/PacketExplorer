/** Exact-source V8 range mapping. Unmapped locations are never credited. */
import fs from 'node:fs';
import {gzipSync,gunzipSync} from 'node:zlib';
import {createHash} from 'node:crypto';
export function sourceSections(html){
 const out={};for(const m of html.matchAll(/<script(?: id="(core|jsDissectorCore|luaPort|luaIR|luaWorker)"| type="(module)")(?: type="text\/plain")?>([\s\S]*?)<\/script>/g))out[m[1]||m[2]]=m[3];
 if(Object.keys(out).length!==6)throw Error('Missing application source sections: '+Object.keys(out));return out;
}
export const digest=s=>createHash('sha256').update(s).digest('hex');
export function makeMapper(sections){
 const lines=new Map(),result={};
 for(const [name,source] of Object.entries(sections)){
  result[name]={observed:new Uint8Array(source.length),hit:new Uint8Array(source.length)};
  let off=0;for(const line of source.split('\n')){if(line.trim().length>=24){const loc={name,off,line};lines.set(line,lines.has(line)?null:loc)}off+=line.length+1}
 }
 let scripts=0,exact=0,partial=0;
 function add(source,functions){
  if(typeof source!=='string'||!source.length||!functions.length)return;
  // Match exact full sections, otherwise unique verbatim lines only. Never match
  // a reformatted/equivalent fragment or credit ambiguous repeated source lines.
  const mappings=[];const full=[];
  for(const [name,body] of Object.entries(sections)){const start=source.indexOf(body);if(start>=0){mappings.push({name,off:0,start,len:body.length});full.push([start,start+body.length]);exact++}}
  let start=0;for(const line of source.split('\n')){const loc=lines.get(line);if(loc&&!full.some(([a,b])=>start>=a&&start+line.length<=b)){mappings.push({...loc,start,len:line.length});partial++}start+=line.length+1}
  if(!mappings.length)return;
  scripts++;
  const counts=new Uint8Array(source.length),known=new Uint8Array(source.length);
  const ranges=functions.flatMap(f=>f.ranges).filter(r=>r.startOffset>=0&&r.endOffset<=source.length&&r.startOffset<r.endOffset).sort((a,b)=>a.startOffset-b.startOffset||b.endOffset-a.endOffset);
  // Nested V8 function/block ranges override parents, including zero-hit functions.
  for(const r of ranges){known.fill(1,r.startOffset,r.endOffset);counts.fill(r.count>0?1:0,r.startOffset,r.endOffset)}
  for(const {name,off,start,len} of mappings){const a=result[name];for(let i=0;i<len;i++){if(known[start+i])a.observed[off+i]=1;if(counts[start+i])a.hit[off+i]=1}}
 }
 function snapshot(){return {sections:Object.fromEntries(Object.entries(result).map(([k,v])=>[k,{sha256:digest(sections[k]),observed:gzipSync(v.observed).toString('base64'),hit:gzipSync(v.hit).toString('base64')} ])),scripts,exact,partial}}
 return {add,snapshot,result};
}
export function mergeSnapshots(sections,snapshots){
 const result=Object.fromEntries(Object.entries(sections).map(([k,v])=>[k,{observed:new Uint8Array(v.length),hit:new Uint8Array(v.length)}]));
 let scripts=0,exact=0,partial=0;
 for(const snap of snapshots){if(Object.keys(snap.sections).length!==Object.keys(sections).length)throw Error('Coverage source section inventory mismatch');
  for(const [k,source] of Object.entries(sections)){const s=snap.sections[k];if(!s||s.sha256!==digest(source))throw Error('Coverage source identity mismatch: '+k);
   for(const kind of ['observed','hit']){const a=gunzipSync(Buffer.from(s[kind],'base64'));if(a.length!==source.length)throw Error('Coverage source length mismatch');for(let i=0;i<a.length;i++){if(a[i]>1)throw Error('Invalid coverage bit');result[k][kind][i]|=a[i]}}
  }scripts+=snap.scripts;exact+=snap.exact;partial+=snap.partial;
 }
 return {result,scripts,exact,partial};
}
