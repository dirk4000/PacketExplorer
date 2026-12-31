import { grabProductText, productLine, readProductHtml } from "./helpers/product-html.mjs";
import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=readProductHtml();
const fn=html.match(/function detailToggleMouseDown\(e\)\{[^\n]+/)[0];const ctx=vm.createContext({});vm.runInContext(fn,ctx);
for(const [button,toggle,want] of [[0,true,true],[0,false,false],[2,true,false],[1,true,false]]){let prevented=0,stopped=0;ctx.detailToggleMouseDown({button,target:{closest:s=>toggle?{}:null},preventDefault(){prevented++},stopPropagation(){stopped++}});assert.equal(prevented,Number(want));assert.equal(stopped,Number(want))}
assert.match(html, /addEventListener\((['"])mousedown\1,detailToggleMouseDown,true\)/);
assert.match(html, /(?:#grid_packetDetails_records,#grid_packetDetails_frecords|#grid_packetDetails_frecords,#grid_packetDetails_records)\{overflow-anchor:none;scroll-behavior:auto\}/);
assert.match(html, /detailGrid\.last\.scrollTop=el\.scrollTop[;}]+detailGrid\.scroll\?\.\(\)/);
console.log('PASS RC110 disclosure mousedown guard, ordinary row selection unaffected, explicit grid scroll restoration');
