import { grabProductText, productLine, readProductHtml } from "./helpers/product-html.mjs";
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const html=readProductHtml();
const menu=html.match(/<div class="menuPanel analyzeMenu">([\s\S]*?)<\/div>\s*<\/details>/)[1];
const ids=[...menu.matchAll(/<button\b[^>]*\bid="([^"]+)"/g)].map(m=>m[1]);
assert.equal(ids.length,18);
assert.equal(new Set(ids).size,18);
for(const id of ['statistics','topoOpen','igmpOpen','mxOpen','ctOpen','fpOpen','anOpen','coOpen','syOpen','ptOpen','basics','expertOverviewOpen','unifiedOpen','txOpen','tcpPerfOpen','trdpAnalysisOpen','timingOpen','compare']) assert.ok(ids.includes(id),id);
assert.equal([...menu.matchAll(/class="menuGroup" role="group"/g)].length,4);
const splitter=html.match(/<[^>]+\bid="split"[^>]*>/)?.[0];
assert.ok(splitter);
for(const attribute of ['role="separator"','tabindex="0"','aria-orientation="horizontal"']) {
  assert.ok(splitter.includes(attribute),attribute);
}
assert.ok(/<label class="filterLabel" for="filter">Display filter<\/label>/.test(html));
assert.ok(html.includes('id="professional-ui-rc92"'));
const code=[
  productLine(html, "function resizePacketPanes("),
  productLine(html, "$('split').onkeydown=")
].join("\n");
const elements={lower:{offsetHeight:200,style:{}},split:{}};
let resized=0,detailResized=0;
const ctx=vm.createContext({window:{},$:id=>elements[id],document:{querySelector:()=>({clientHeight:600})},grid:{resize:()=>resized++},detailGrid:{resize:()=>detailResized++}});
vm.runInContext(code,ctx);
function key(key,shiftKey=false){let prevented=false;elements.split.onkeydown({key,shiftKey,preventDefault(){prevented=true}});return prevented}
assert.equal(key('ArrowUp'),true);assert.equal(elements.lower.style.height,'216px');
assert.equal(key('ArrowDown',true),true);assert.equal(elements.lower.style.height,'152px');
assert.equal(key('Home'),true);assert.equal(elements.lower.style.height,'470px');
assert.equal(key('End'),true);assert.equal(elements.lower.style.height,'85px');
assert.equal(key('Tab'),false);assert.equal(resized,4);assert.equal(detailResized,4);
console.log('PASS RC92 menu coverage, semantic controls, keyboard resizing/clamping and both grid resize calls');
// RC149: File is ordered by capture, live and export; the redundant bundle
// entry is gone, but the Open picker and Plugins Settings still import ZIPs.
const fileMenu=html.match(/<summary>File ▾<\/summary>\s*<div class="menuPanel fileMenu">([\s\S]*?)<\/div>\s*<\/details>/)[1];
assert.deepEqual([...fileMenu.matchAll(/<div class="menuGroup" role="group" aria-label="([^"]+)"/g)].map(m=>m[1]),['Capture files','Live capture','Export']);
assert.deepEqual([...fileMenu.matchAll(/<button\b[^>]*\bid="([^"]+)"/g)].map(m=>m[1]),['append','openDirect','appendDirect','liveOpen','exportPcap','csv','bundleExport','workspaceExport']);
assert(!html.includes('id="bundleImport"'));assert(html.includes('id="bundleImportSettings"'));assert(!html.includes("$('bundleImport')"));
assert.match(html,/<summary>Signals ▾<\/summary>[\s\S]*?id="clearLinkedRange"/);
const grab = (a, b) => grabProductText(html, a, b);
const pickCode=grab('let appendSelection=false,directSelection=false;','function psResetCaptureViewReferences('),loadCode=grab('async function loadCaptureFiles(','$(\'bundleInput\').onchange');
const changeCode=productLine(html, "$('captureInput').onchange=");
const chooser=new Function('assert',`return(async()=>{let busy=false,bundleBusy=false;const controls=new Map(),events=[],captures=[{}],importScopes=new Map();let allowed=true;const $=id=>{if(!controls.has(id))controls.set(id,{click(){events.push(['picker',id])}});return controls.get(id)};const status=()=>{},alert=()=>{},confirm=()=>allowed;const replaceCaptureState=()=>events.push(['replace']);const prepareCaptureImport=async(files,o)=>events.push(['preview',files.map(f=>f.name),o.replace]);const addCaptures=async(files)=>events.push(['direct',files.map(f=>f.name)]);const inspectBundle=async(file,o)=>events.push(['bundle',file.name,o.append]);const importPlugins=async()=>{};${pickCode}\n${loadCode}\n${changeCode}\nconst selected=async(id,name)=>{$(id).onclick();assert.deepEqual(events.shift(),['picker','captureInput']);const f={name};$('captureInput').onchange({target:{files:[f],value:'x'}});await new Promise(r=>setTimeout(r,0));};
await selected('open','a.pcap');assert.deepEqual(events.splice(0),[['preview',['a.pcap'],true]]);await selected('append','b.pcap');assert.deepEqual(events.splice(0),[['preview',['b.pcap'],false]]);await selected('openDirect','c.pcap');assert.deepEqual(events.splice(0),[['replace'],['direct',['c.pcap']]]);await selected('appendDirect','d.pcap');assert.deepEqual(events.splice(0),[['direct',['d.pcap']]]);await selected('open','workspace.zip');assert.deepEqual(events.splice(0),[['bundle','workspace.zip',false]]);await selected('appendDirect','bundle.zip');assert.deepEqual(events.splice(0),[['bundle','bundle.zip',true]]);allowed=false;await selected('openDirect','cancel.pcap');assert.deepEqual(events,[]);busy=true;$('open').onclick();assert.deepEqual(events,[]);})()`);
await chooser(assert);
console.log('PASS RC149 ordered File menu, shared ZIP importer, preview vs direct routes, replace confirmation and busy guard');
