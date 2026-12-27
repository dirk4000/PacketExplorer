import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
const fn=html.match(/function detailToggleMouseDown\(e\)\{[^\n]+/)[0];const ctx=vm.createContext({});vm.runInContext(fn,ctx);
for(const [button,toggle,want] of [[0,true,true],[0,false,false],[2,true,false],[1,true,false]]){let prevented=0,stopped=0;ctx.detailToggleMouseDown({button,target:{closest:s=>toggle?{}:null},preventDefault(){prevented++},stopPropagation(){stopped++}});assert.equal(prevented,Number(want));assert.equal(stopped,Number(want))}
assert(html.includes("addEventListener('mousedown',detailToggleMouseDown,true)"));
assert(html.includes('#grid_packetDetails_records,#grid_packetDetails_frecords{overflow-anchor:none;scroll-behavior:auto}'));
assert(html.includes('detailGrid.last.scrollTop=el.scrollTop;detailGrid.scroll?.()'));
console.log('PASS RC110 disclosure mousedown guard, ordinary row selection unaffected, explicit grid scroll restoration');
