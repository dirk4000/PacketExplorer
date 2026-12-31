import { grabProductText, productLine, readProductHtml } from "./helpers/product-html.mjs";
import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=readProductHtml();
for(const id of ['core','luaIR'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const grab = (a, b) => grabProductText(html, a, b);
const detailHelpers=grab('function psVisibleTree(','async function psLuaDetail(')+grab('function detailValue(','const detailGrid=')+grab('function detailSelectionFields(','function toggleDetailRow(');
const entries=['debug.lua','dbg.helper.lua'].map((name,i)=>({name,module:!!i,code:fs.readFileSync(new URL('../examples/debugger/'+name,import.meta.url),'utf8')}));
const b=fs.readFileSync(new URL('../examples/debugger/debug.pcap',import.meta.url)),raw=b.buffer.slice(b.byteOffset,b.byteOffset+b.byteLength),m=[...parseCapture(raw)][0],p=decode(raw,m);
assert.equal(p.payload,28);assert.equal(p.payloadEnd,31);assert.equal(p.dp,32080);
const bytes=new Uint8Array(raw,m.off+p.payload,p.payloadEnd-p.payload),result=psLuaCompile(entries,{packetBudget:32768}).decode({id:1,proto:'udp',sp:p.sp,dp:p.dp,stage:'packet',bytes,detail:true,protocolPresence:true});
assert.equal(result.values['dbgproto.value'],9320);
const helpers=new Function(detailHelpers+';return {psMergedPluginFields,detailMatches,detailSelectionFields}')();
const fields=helpers.psMergedPluginFields(result.details,Object.entries(result.values),p.payload).map((f,i)=>({...f,rowId:i+2}));
for(let i=0;i<fields.length;i++)fields[i].hasChildren=!!(fields[i].tree&&fields[i+1]?.tree&&fields[i+1].depth>fields[i].depth);
const g={name:'Lua · dbgproto',rowId:1,fields},visible=helpers.detailMatches([g],'dbgproto.value')[0].visible;
assert.equal(visible.length,2);
assert.equal(visible[0].hasChildren,true);
assert.equal(visible[1].rawKey,'dbgproto.value');
const offsets=row=>[...new Set(helpers.detailSelectionFields([g],[row.rowId]).flatMap(f=>Array.from({length:f.len},(_,i)=>f.off+i)))];
assert.deepEqual(offsets(visible[0]),[28,29,30]);
assert.deepEqual(offsets(visible[1]),[28,29]);
console.log('PASS RC100 real Lua fixture: filter includes parent then leaf; subtree covers 28,29,30, uint16 leaf covers 28,29; expected browser test selectors corrected');

// Native touch slider is persistent across redraws; a new zoom updates the domain,
 // and user input invokes the current callback once without causing a scroll feedback loop.
const panCode=grab('function peTouchPan(','function syncTimePan(');
let inserted=0;const dom={createElement(){return {setAttribute(){}}}},el={insertAdjacentElement(where,slider){assert.equal(where,'afterend');this.slider=slider;inserted++}};
const pan=new Function('document',panCode+';return peTouchPan')(dom);let target=null;
pan(el,true,.25,x=>target=x);assert.equal(el.slider.value,'2500');assert.equal(el.slider.hidden,false);
pan(el,true,.5,x=>target=x*10);assert.equal(inserted,1);el.slider.value='10000';el.slider.oninput();assert.equal(target,10);
pan(el,false,0,()=>{});assert.equal(el.slider.hidden,true);
console.log('PASS RC143 touch pan control: persistent slider, updated zoom domain, exact endpoint, disabled state');
// RC145: responsive removal of the inline control without changing the saved
// default; exercise the actual General Settings option and draft-only handler.
const mobileCSS=html.match(/<style id="mobile-rc143">([\s\S]*?)<\/style>/)[1];
assert.match(mobileCSS,/@media\s*\(max-width:\s*700px\),\s*\(pointer:\s*coarse\)\s+and\s*\(max-height:\s*530px\)\s*\{[\s\S]*?\.filterbar\s+\.msgToggle\s*\{\s*display:\s*none\s*;?\s*\}/);
assert.equal(defaultConfig().messageRows,true);assert.equal(migrateConfig({...defaultConfig(),messageRows:false}).messageRows,false);
const settingCode=grab("const messageRows=node('input',{id:'settingsMessageRows'","const reassembly=node('input'");
const buildSetting=new Function('draft','node','body',settingCode+';return messageRows');
const fakeNode=(type,props,...children)=>({type,...props,children});let d=copyConfig(defaultConfig()),option=buildSetting(d,fakeNode,{append(){}});
assert.equal(option.checked,true);option.checked=false;option.onchange();assert.equal(d.messageRows,false);assert.equal(defaultConfig().messageRows,true);
option=buildSetting(d,fakeNode,{append(){}});assert.equal(option.checked,false);option.checked=true;option.onchange();assert.equal(d.messageRows,true);
console.log('PASS RC145 mobile hides inline Messages control; General Settings default, draft change, saved false and re-enable');
// RC146: translation hints are English and icon controls keep accessible names.
assert.match(html,/<html lang="en" translate="no" class="notranslate">/);
assert.match(html,/<meta name="google" content="notranslate"\s*\/?>/);
for(const id of ['peMobileMenu','peMobileFiles','peMobileDetails','open','gotoFrame','help','apply','filterReferenceOpen']){
 const button=html.match(new RegExp('<button[^>]*id="'+id+'"[^>]*>[\\s\\S]*?</button>'))?.[0];assert(button,id);assert.match(button,/aria-label="[^"]+"/);assert.match(button,/<svg\b(?=[^>]*\bclass="peIcon")(?=[^>]*\baria-hidden="true")[^>]*>/);
}
assert.match(mobileCSS,/\.peDesktopLabel\{display:none\}/);
assert.match(mobileCSS,/\.peIcon\{display:block/);
// Refresh must update the visible count, preserve the icon DOM, and preserve
// the accessible name and panel expansion states for assistive technology.
const refreshCode=grab('function peMobileRefresh(){','function peFocusChrome(');
const controls=new Map(['peMobileMenu','peMobileFiles','peMobileDetails','peMobileFileCount'].map(id=>[id,{attrs:{},setAttribute(k,v){this.attrs[k]=v}}]));
const captures=[],flags=new Set(['pe-mobile-menu-closed','pe-mobile-files-open']);let resizeCalls=0;
const refresh=new Function('$','document','captures','peMobileActive','requestAnimationFrame','grid','detailGrid',refreshCode+';return peMobileRefresh')(id=>controls.get(id),{body:{classList:{contains:k=>flags.has(k)}}},captures,()=>true,fn=>fn(),{resize:()=>resizeCalls++},{resize:()=>resizeCalls++});
refresh();assert.equal(controls.get('peMobileFileCount').hidden,true);assert.equal(controls.get('peMobileFiles').attrs['aria-label'],'Loaded files');
captures.push({},{});refresh();assert.equal(controls.get('peMobileFileCount').textContent,'2');assert.equal(controls.get('peMobileFileCount').hidden,false);assert.equal(controls.get('peMobileFiles').attrs['aria-label'],'Loaded files (2)');assert.equal(controls.get('peMobileFiles').attrs['aria-expanded'],'true');assert.equal(controls.get('peMobileFiles').textContent,undefined);assert.equal(resizeCalls,4);
console.log('PASS RC146 English translation hints, icon accessible names, mobile/desktop visibility, dynamic count and icon preservation');
// RC147: drag the edge of a touch header, update actual grid size, commit once.
const touchCode=grab('function peTouchColumnWidth(','function peMobileActive(');
const handlers={},host={addEventListener(k,f){handlers[k]=f},setPointerCapture(){},releasePointerCapture(){}};let resize=0,last=null;const grid={columns:[{size:'100px',resizable:true}],resize(){resize++}};
const bind=new Function('peMobileActive',touchCode+';return peBindTouchColumns')(()=>true);bind(grid,host,(i,w)=>last=[i,w]);
const cell={getAttribute:()=> '0',getBoundingClientRect:()=>({width:100,right:100})},event=(x,type='touch')=>({pointerId:5,pointerType:type,clientX:x,target:{closest:k=>k.includes('td[col]')?cell:null},preventDefault(){},stopImmediatePropagation(){}});
handlers.pointerdown(event(40));handlers.pointermove(event(80));assert.equal(resize,0,'ordinary header touch is not a resize');handlers.pointerdown(event(97,'mouse'));handlers.pointermove(event(150));assert.equal(resize,0,'desktop mouse untouched');handlers.pointerdown(event(97));handlers.pointermove(event(147));assert.equal(grid.columns[0].size,'150px');handlers.pointerup(event(147));assert.deepEqual(last,[0,150]);assert.equal(resize,1);
// Mobile splitter has a smaller minimum packet-list pane than desktop.
const splitCode=html.match(/function resizePacketPanes\(height\)\{[^\n]+\}/)[0],splitNodes={split:{offsetHeight:18},lower:{style:{}}};const splitter=new Function('peMobileActive','document','$','grid','detailGrid',splitCode+';return resizePacketPanes')(()=>true,{querySelector(){return {clientHeight:400}}},id=>splitNodes[id],{resize(){}},{resize(){}});assert.equal(splitter(Infinity),328);assert.equal(splitNodes.lower.style.height,'328px');assert.equal(splitter(0),85);
const focusCode=grab('function peFocusChrome(','$(\'peMobileFocus\').onclick');const flags2=new Set(),cl={contains:k=>flags2.has(k),add:k=>flags2.add(k),remove:(...ks)=>ks.forEach(k=>flags2.delete(k)),toggle(k,on){on?flags2.add(k):flags2.delete(k)}};const btns={peMobileFocus:{setAttribute(k,v){this[k]=v}},peFocusReveal:{setAttribute(k,v){this[k]=v}}};
const focus=new Function('document','$','peMobileActive','peMobileRefresh',focusCode+';return {peToggleFocus,peFocusChrome,peFocusTopGesture}')({body:{classList:cl},documentElement:{requestFullscreen:async()=>{throw Error('fullscreen denied')}}},id=>btns[id],()=>true,()=>{});await focus.peToggleFocus();assert(flags2.has('pe-mobile-focus'));assert(!flags2.has('pe-mobile-chrome-open'));assert(focus.peFocusTopGesture(20,65,true,true));assert(!focus.peFocusTopGesture(20,65,false,true));focus.peFocusChrome(true);assert(flags2.has('pe-mobile-chrome-open'));await focus.peToggleFocus();assert(!flags2.has('pe-mobile-focus'));
assert.equal(psS7ReturnLabel('pdu.s7comm.data_items[0].return_code',255),'0xFF (Success)');assert.equal(psS7ReturnLabel('s7comm.data_items[1].return_code',5),'0x05 (Address out of range)');assert.equal(psS7ReturnLabel('modbus.return_code',255),null);
console.log('PASS RC147 mobile touch column width, expanded splitter, focus fallback/reveal and S7 return-code labels');
// RC148: W2UI 2.0 focuses a textarea on row selection, even for read-only
// tables. Preserve keyboard focus while suppressing the mobile IME, including
// recreated sinks, desktop restoration and unrelated real editable fields.
const keyboardCode=grab('function peGridKeyboardMode(','function peTouchColumnWidth(');
const sink=(readOnly=false,inputMode=null,klass='w2ui-grid-focus-input')=>({tagName:'TEXTAREA',readOnly,classList:{contains:k=>k===klass},attrs:new Map(inputMode===null?[]:[['inputmode',inputMode]]),getAttribute(k){return this.attrs.get(k)??null},setAttribute(k,v){this.attrs.set(k,v)},removeAttribute(k){this.attrs.delete(k)}});
let current=sink(),observed,mediaListener,disconnected=0,removed=0,destroyed=0;
const media={matches:true,addEventListener(k,f){assert.equal(k,'change');mediaListener=f},removeEventListener(k,f){assert.equal(f,mediaListener);removed++}};
class Observe{constructor(fn){observed=fn}observe(host,opts){assert.deepEqual(opts,{childList:true,subtree:true})}disconnect(){disconnected++}}
const keys=new Function('matchMedia','MutationObserver',keyboardCode+';return {peGridKeyboardMode,peProtectReadOnlyGrid}')(()=>media,Observe);
const g2={destroy(){destroyed++}},host2={querySelector(q){assert.equal(q,'textarea.w2ui-grid-focus-input');return current}};
keys.peProtectReadOnlyGrid(g2,host2);assert.equal(current.readOnly,true);assert.equal(current.getAttribute('inputmode'),'none');
// A real editor is never made readonly, and original iOS/read-only state is retained.
const editor=sink(false,'text','actual-editor'),saved=new WeakMap();keys.peGridKeyboardMode(editor,true,saved);assert.equal(editor.readOnly,false);assert.equal(editor.getAttribute('inputmode'),'text');
const ios=sink(true,'text');keys.peGridKeyboardMode(ios,true,saved);keys.peGridKeyboardMode(ios,false,saved);assert.equal(ios.readOnly,true);assert.equal(ios.getAttribute('inputmode'),'text');
current=sink();observed();assert.equal(current.readOnly,true);assert.equal(current.getAttribute('inputmode'),'none');media.matches=false;mediaListener();assert.equal(current.readOnly,false);assert.equal(current.getAttribute('inputmode'),null);
media.matches=true;mediaListener();assert.equal(current.readOnly,true);assert.equal(current.getAttribute('inputmode'),'none');g2.destroy();assert.deepEqual([disconnected,removed,destroyed],[1,1,1]);
console.log('PASS RC148 mobile W2UI IME suppression, original state restoration, replacement and teardown; real editors untouched');
// RC150: use the real topology capture and actual SVG rendering functions.
const tc=fs.readFileSync(new URL('../examples/topology-demo.pcap',import.meta.url)),tb=Uint8Array.from(tc).buffer;
const tm=topologyModel([...parseCapture(tb)].map((m,i)=>({...m,...decode(tb,m),id:i+1,file:0})));
assert.equal(tm.edges.size,11);
const topoEls=Object.fromEntries(['topoSvg','topoSearch','topoLimit','topoGraphNote','topoMain','topoDetail','topoDetailToggle','topoDialog'].map(id=>[id,{attrs:{},dataset:{},children:[],setAttribute(k,v){this.attrs[k]=String(v)},append(...x){this.children.push(...x)},replaceChildren(){this.children=[]}}]));
Object.assign(topoEls.topoSvg,{clientWidth:332,clientHeight:470});topoEls.topoSearch.value='';topoEls.topoLimit.value='12';topoEls.topoDialog.open=true;
let selected=null;
const topoCode=grab('function topoMatches(','function topoRender(');
const renderTopo=new Function('$','topoModel','topoName','topoList','topoSvg','fmt','peMobileActive','topoSelect','requestAnimationFrame','topoGrid','let topoSelection=null;'+topoCode+';return {topoDraw,topoSetDetail,topoViewport,topoEdgeShape}')(
 id=>topoEls[id],tm,n=>n.addr,s=>[...s].join(', '),(tag,attrs,text)=>({tag,attrs:attrs||{},text,children:[],append(...x){this.children.push(...x)}}),n=>String(n),()=>true,r=>selected=r,fn=>fn(),null);
renderTopo.topoSetDetail(false);assert.equal(topoEls.topoDetail.hidden,true);assert.equal(topoEls.topoDetailToggle.attrs['aria-expanded'],'false');
const svg=topoEls.topoSvg,flat=e=>[e,...(e.children||[]).flatMap(flat)],labels=flat(svg).filter(e=>e.attrs?.['data-edge-count']!==undefined);
assert.equal(labels.length,11);assert.deepEqual(new Map(labels.map(e=>[e.attrs['data-edge-key'],Number(e.text)])),new Map([...tm.edges].map(([k,e])=>[k,e.packets])));
const [, ,vw,vh]=svg.attrs.viewBox.split(' ').map(Number);assert(vh>vw);
for(const label of labels){assert(label.attrs.x>0&&label.attrs.x<vw&&label.attrs.y>0&&label.attrs.y<vh);const target=flat(svg).find(e=>e.attrs?.['data-topo-pick']==='label'&&e.attrs['data-edge-key']===label.attrs['data-edge-key']);assert(target);const hit=target.children.find(e=>e.attrs?.['data-edge-hit']!==undefined);assert.equal(hit.attrs['pointer-events'],'all');assert.equal(hit.attrs['fill-opacity'],0);assert(hit.attrs.x<label.attrs.x&&hit.attrs.x+hit.attrs.width>label.attrs.x);assert(hit.attrs.y<label.attrs.y&&hit.attrs.y+hit.attrs.height>label.attrs.y);assert.equal(label.attrs['pointer-events'],'all');target.onclick();assert.equal(selected.raw.key,label.attrs['data-edge-key']);}
for(const edge of tm.edges.values()){const reverse=[...tm.edges.values()].find(e=>e.a===edge.b&&e.b===edge.a&&e.key!==edge.key);if(reverse){const get=k=>labels.find(e=>e.attrs['data-edge-key']===k);assert.notDeepEqual([get(edge.key).attrs.x,get(edge.key).attrs.y],[get(reverse.key).attrs.x,get(reverse.key).attrs.y]);}}
renderTopo.topoSetDetail(true);assert.equal(topoEls.topoDetail.hidden,false);assert.equal(topoEls.topoDetailToggle.attrs['aria-expanded'],'true');assert.equal(flat(svg).filter(e=>e.attrs?.['data-edge-count']!==undefined).length,11);
assert.deepEqual(renderTopo.topoViewport(900,600,false),{w:920,h:530});assert(renderTopo.topoViewport(700,300,true).w>renderTopo.topoViewport(700,300,true).h);
const np={x:100,y:100};assert(renderTopo.topoEdgeShape(np,np).end.y<78);
assert.match(html,/topoSetDetail\(!peMobileActive\(\)\)/);
console.log('PASS RC150 topology demo: 11 exact directed counts, separate reverse labels, click targets, portrait/landscape view, self-loop and detail toggle');
// RC151: expanded logical graph, camera transforms and real gesture handlers.
const cameraFunctions=new Function('$',grab('function topoViewport(','function topoEdgeShape(')+';return {topoLayout,topoCameraConfigure,topoCameraMove,topoCameraFit,topoBindGestures}')(()=>null);
const {topoLayout,topoCameraConfigure,topoCameraMove,topoCameraFit,topoBindGestures}=cameraFunctions;
const denseRows=Array.from({length:20},(_,i)=>({raw:{key:String(i)}})),base={w:440,h:620};
for(const hub of [null,denseRows[0]])for(const dims of [base,{w:900,h:380},{w:440,h:440}]){const dense=topoLayout(denseRows,hub,dims,true),ns=[...dense.positions.values()];assert(dense.w>dims.w||dense.h>dims.h);assert.equal(ns.length,20);
 for(let i=0;i<ns.length;i++){assert(ns[i].x>=57&&ns[i].x<=dense.w-57&&ns[i].y>=22&&ns[i].y<=dense.h-22);for(let j=i+1;j<ns.length;j++)assert(Math.abs(ns[i].x-ns[j].x)>=141.999||Math.abs(ns[i].y-ns[j].y)>=77.999,'overlapping endpoint boxes')}}
const world=topoLayout(denseRows,denseRows[0],base,true),listeners={},captures151=[];
const gestureSvg={clientWidth:320,clientHeight:450,attrs:{},setAttribute(k,v){this.attrs[k]=String(v)},getBoundingClientRect(){return {left:0,top:0,width:320,height:450}},addEventListener(k,f){listeners[k]=f},setPointerCapture(id){captures151.push(id)}};
topoCameraConfigure(gestureSvg,base,world,true);const c151=gestureSvg.topoCamera;assert(c151.zoom>1);assert(c151.w<world.w||c151.h<world.h);
topoCameraFit(gestureSvg);assert.equal(c151.zoom,1);assert(c151.w>=world.w-1e-8&&c151.h>=world.h-1e-8);
const anchor={x:.4,y:.45},before={x:c151.x+anchor.x*c151.w,y:c151.y+anchor.y*c151.h};
topoCameraMove(gestureSvg,anchor,anchor,2);assert.equal(c151.zoom,2);assert(Math.abs(c151.x+anchor.x*c151.w-before.x)<1e-8);assert(Math.abs(c151.y+anchor.y*c151.h-before.y)<1e-8);
topoCameraConfigure(gestureSvg,base,world,true);assert.equal(gestureSvg.topoCamera,c151);assert.equal(c151.zoom,2);
topoBindGestures(gestureSvg);
let prevented=0,stopped=0;const ev=(id,x,y,extra={})=>({pointerId:id,clientX:x,clientY:y,pointerType:'touch',detail:1,preventDefault(){prevented++},stopImmediatePropagation(){stopped++},...extra});
listeners.pointerdown(ev(1,150,180));listeners.pointermove(ev(1,152,181));listeners.pointerup(ev(1,152,181));listeners.click(ev(1,152,181));assert.equal(stopped,0,'short tap must select');
const panBefore=c151.x;listeners.pointerdown(ev(1,160,200));listeners.pointermove(ev(1,120,200));assert(c151.x>panBefore);assert(captures151.includes(1));listeners.pointerup(ev(1,120,200));listeners.click(ev(1,120,200));assert.equal(stopped,1,'drag must not select');
const pinchBefore=c151.zoom;listeners.pointerdown(ev(1,120,200));listeners.pointerdown(ev(2,200,200));
// Transfer implicit pointer capture from a child to SVG must not end the pinch.
listeners.lostpointercapture(ev(1,120,200,{target:{}}));
listeners.pointermove(ev(1,90,200));listeners.pointermove(ev(2,230,200));assert(c151.zoom>pinchBefore);listeners.pointerup(ev(2,230,200));const z=c151.zoom;listeners.pointermove(ev(1,100,200));assert.equal(c151.zoom,z,'remaining finger pans, no zoom jump');listeners.pointercancel(ev(1,100,200));listeners.click(ev(1,100,200));assert.equal(stopped,2);
listeners.wheel(ev(1,160,225,{deltaY:-100}));assert(c151.zoom>z);assert(prevented>0);
topoCameraMove(gestureSvg,{x:.5,y:.5},{x:-10,y:15},100);assert.equal(c151.zoom,8);assert(c151.x>=0&&c151.x+c151.w<=world.w+1e-8);assert(c151.y>=0&&c151.y+c151.h<=world.h+1e-8);
gestureSvg.clientWidth=700;gestureSvg.clientHeight=300;topoCameraConfigure(gestureSvg,{w:880,h:380},world,true);assert.equal(gestureSvg.topoCamera.zoom,8);assert(Math.abs(gestureSvg.topoCamera.w/gestureSvg.topoCamera.h-700/300)<1e-8);
topoCameraFit(gestureSvg);assert.equal(gestureSvg.topoCamera.zoom,1);assert(gestureSvg.topoCamera.w>=world.w-1e-8&&gestureSvg.topoCamera.h>=world.h-1e-8);
assert.match(html,/if\(c\)\{?svg\.setAttribute\((['"])viewBox\1,`0 0 \$\{c\.worldW\} \$\{c\.worldH\}`\)/);
console.log('PASS RC151 dense topology (20 nodes, three aspect ratios, hub and ring), anchored pinch, drag and tap separation, pointer transfer, wheel, camera bounds, fit, resize and full-world SVG export');

// RC152: native release selects independently of the subsequent SVG click;
// the same action must not run twice and drag/cancel/pinch must never select.
let taps152=0;const hit152={closest:q=>{assert.equal(q,'[data-topo-pick]');return {onclick:()=>taps152++}}};
const tapEvent=(id,x,y,extra={})=>ev(id,x,y,{target:hit152,...extra});
listeners.pointerdown(tapEvent(4,160,200));listeners.pointerup(tapEvent(4,160,200));assert.equal(taps152,1);
const stoppedBefore=stopped;listeners.click(tapEvent(4,160,200));assert.equal(stopped,stoppedBefore+1);
listeners.pointerdown(tapEvent(4,160,200));listeners.pointermove(tapEvent(4,130,200));listeners.pointerup(tapEvent(4,130,200));assert.equal(taps152,1);
listeners.pointerdown(tapEvent(4,160,200));listeners.pointercancel(tapEvent(4,160,200));assert.equal(taps152,1);
listeners.pointerdown(tapEvent(4,160,200));listeners.pointerdown(tapEvent(5,200,200));listeners.pointerup(tapEvent(5,200,200));listeners.pointerup(tapEvent(4,160,200));assert.equal(taps152,1);
listeners.pointerdown(tapEvent(4,160,200,{pointerType:'mouse',button:0}));listeners.pointerup(tapEvent(4,160,200,{pointerType:'mouse'}));assert.equal(taps152,1,'desktop retains native click');
console.log('PASS RC152 full label hit rectangles, direct touch release once, no tap on drag/pinch/cancel, desktop click preserved');
