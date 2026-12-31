import { grabProductText, productLine, readProductHtml } from "./helpers/product-html.mjs";
import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=readProductHtml();
const clip = grabProductText(html, 'let detailCopyOwner=false;', "$('tree').addEventListener('contextmenu'");
const listeners={},body={},tree={closest:s=>s.includes('#tree')?tree:null},button={closest:s=>s.includes('#detailCopy')?button:null},input={closest:()=>null};
const document={body,addEventListener:(name,fn)=>listeners[name]=fn};
let copied=0,selection='',ids=[1],writes=[];
const ctx=vm.createContext({document,window:{getSelection:()=>({toString:()=>selection})},detailSelectedIds:()=>ids,copySelectedDetail:()=>copied++,detailCopyText:()=> 'FULL VALUE',detailGroups:[]});
vm.runInContext(clip,ctx);
function event(target,key='c'){return {target,key,ctrlKey:true,preventDefault(){this.prevented=true},stopImmediatePropagation(){this.stopped=true}}}
let e=event(tree);listeners.pointerdown(e);listeners.keydown(e);assert(e.prevented&&e.stopped);assert.equal(copied,1);
e=event(body);listeners.keydown(e);assert(e.prevented&&e.stopped);assert.equal(copied,2);
e=event(input);listeners.focusin(e);listeners.keydown(e);assert(!e.prevented);assert.equal(copied,2);
e=event(body);listeners.keydown(e);assert(!e.prevented);assert.equal(copied,2);
e=event(button);listeners.pointerdown(e);listeners.keydown(e);assert(e.prevented);assert.equal(copied,3);
selection='selected page text';e=event(body);listeners.keydown(e);assert(!e.prevented);assert.equal(copied,3);
selection='';e=event(tree);e.clipboardData={setData:(k,v)=>writes.push([k,v])};listeners.copy(e);assert.deepEqual(writes,[['text/plain','FULL VALUE']]);
ids=[];e=event(tree);listeners.keydown(e);assert(!e.prevented);assert.equal(copied,3);
console.log('PASS detail copy routing: real grid, button, transient body focus, unrelated inputs, page text selection, native clipboard event, empty selection');
