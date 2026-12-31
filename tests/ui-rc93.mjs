import { grabProductText, productLine, readProductHtml } from "./helpers/product-html.mjs";
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const html=readProductHtml();
const contracts={
 txDialog:['txGrid','txPlot','txDetail','txProtocol','txScope','txStatusFilter','txFilter','txCSV','txJSON','txClose'],
 trdpAnalysisDialog:['trdpAnalysisGrid','trdpAnalysisPlot','trdpAnalysisDetail','trdpAnalysisSearch','trdpAnalysisScope','trdpAnalysisIssues','trdpAnalysisCSV','trdpAnalysisPan','trdpAnalysisClose'],
 unifiedDialog:['unifiedGrid','unifiedTree','unifiedTreeBytes','unifiedEvents','unifiedDetail','unifiedSearch','unifiedScope','unifiedExport','unifiedFollow','unifiedClose'],
 timingDialog:['timingGrid','timingPlot','timingStats','timingSampleGrid','timingSummaryCSV','timingJump','timingClose'],
 expertOverview:['expertTable','expertSearch','expertSummary','expertBack','expertPrev','expertNext','expertCsv','expertClose'],
 tcpPerfDialog:['tcpPerfGrid','tcpPerfPlot','tcpPerfDetails','tcpPerfCSV','tcpPerfGoto','tcpPerfClose']
};
for(const [id,ids] of Object.entries(contracts)){
 const d=html.match(new RegExp('<dialog id="'+id+'"[\\s\\S]*?</dialog>'))?.[0];
 assert.ok(d,id);for(const field of ids)assert.ok(d.includes('id="'+field+'"'),field);
 if(['txDialog','trdpAnalysisDialog','unifiedDialog','timingDialog'].includes(id))assert.match(d,/class="peAnalysisBody"/);
}
const pairs=[...html.matchAll(/<button\b[^>]*\bclass="peCopyDetail"[^>]*>/g)].map(([tag])=>[
  tag.match(/\bdata-pe-copy="([^"]+)"/)?.[1],
  tag.match(/\bdata-pe-guard="([^"]+)"/)?.[1]
]);
assert.deepEqual(pairs.sort(),[['tcpPerfDetails','tcpPerfCSV'],['trdpAnalysisDetail','trdpAnalysisCSV'],['txDetail','txFilter'],['unifiedDetail','unifiedFilter']].sort());
const src=productLine(html, "function peBindDetailCopy(btn)");
const elements={guard:{disabled:true,hidden:false},target:{innerText:' { "frames": [1,2] } \n'}};
const copies=[];let observed,opts,notify;
const scope=vm.createContext({$:k=>elements[k],copyField:text=>copies.push(text),MutationObserver:class{constructor(fn){notify=fn}observe(el,o){observed=el;opts=o}}});
vm.runInContext(src,scope);
const btn={dataset:{peGuard:'guard',peCopy:'target'}};
scope.peBindDetailCopy(btn);
assert.equal(observed,elements.guard);assert.deepEqual([...opts.attributeFilter],['disabled','hidden']);
assert.ok(btn.disabled);btn.onclick();assert.equal(copies.length,0);
elements.guard.disabled=false;notify();assert.equal(btn.disabled,false);btn.onclick();
assert.deepEqual(copies,['{ "frames": [1,2] }']);
elements.target.innerText='   ';btn.onclick();assert.equal(copies.length,1);
elements.target.innerText='stale';elements.guard.hidden=true;notify();assert.ok(btn.disabled);btn.onclick();assert.equal(copies.length,1);
// Guard is checked synchronously on click even before its observer's delivery.
elements.guard.hidden=false;elements.guard.disabled=true;btn.onclick();assert.equal(copies.length,1);
console.log('PASS RC93 six dialog contracts, four copy mappings, exact selected text, disabled/stale guard, empty and hidden data');
