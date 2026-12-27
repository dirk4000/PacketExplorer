import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8'),mod=html.split('<script type="module">')[1].split('</script>')[0];
const grab=(src,a,b)=>src.slice(src.indexOf(a),src.indexOf(b,src.indexOf(a)+1));
const core=html.match(/<script id="core">([\s\S]*?)<\/script>/)[1];
const c=vm.createContext({assert,console});
vm.runInContext(core+`
const els=new Map(),$=id=>{if(!els.has(id))els.set(id,{value:'',scrollTop:0,scrollLeft:0,setAttribute(){}});return els.get(id)};
const config={},escapeHtml=v=>String(v??'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;'),mark=()=>{},selected=null,selectedMessage=null;
let detailGroups=[],detailSelection=null,detailSearchKey='';const detailClosed=new Set(),detailTreeClosed=new Set(),detailSearchClosed=new Set(),detailSearchTreeClosed=new Set();
class W2Grid{constructor(o){Object.assign(this,o);this.sel=[];this.last={}}render(){}refresh(){}selectNone(){this.sel=[]}select(id){this.sel.push(id)}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}}
`+grab(mod,'function detailValue(','$(\'detailSearch\').addEventListener')+`
const array=Array.from({length:1000},(_,i)=>i),bytes=Uint8Array.from({length:1000},(_,i)=>i%256),text='<tag>&'+ 'a'.repeat(1000)+'END',hex=uaHexText(bytes),obj={label:'<x>',count:1234};
setDetailGroups([{name:'TRDP <PD>',fields:[{key:'Samples',v:array,off:10,len:1000},{key:'Binary',v:bytes,off:1100,len:1000},{key:'String',v:text},{key:'Object',v:obj},{key:'OPC UA Bytes',v:hex,byteValue:true}]}]);
const by=k=>detailGrid.records.find(r=>r.key===k),col=detailGrid.columns.find(c=>c.field==='value');
for(const [k,v] of [['Samples',array],['Binary',bytes],['String',text],['Object',obj],['OPC UA Bytes',hex]]){
 const row=by(k);assert.strictEqual(row.value,v);assert.strictEqual(row.rawValue,v);
 const rendered=col.render(row);assert(rendered.length<500);if(k!=='Object')assert(rendered.includes('…'));
 detailGrid.selectNone();detailGrid.select(row.recid);
 for(const event of [{detail:{text:'wrong preview'}},{text:'wrong preview'}]){
  detailGrid.onCopy(event);assert.equal(event.detail?.text??event.text,detailValue(v));
 }
}
assert(col.render(by('String')).includes('&lt;tag&gt;&amp;'));assert(!col.render(by('String')).includes('END'));assert.equal(by('String').value,text);
assert.equal(detailValue(bytes),hex);assert.equal(detailValue(new DataView(bytes.buffer,7,3)),'07:08:09');
assert.equal(detailGrid.columns[0].render(detailGrid.records[0]).includes('TRDP &lt;PD&gt;'),true);
detailGrid.selectNone();detailGrid.select(by('Samples').recid);detailGrid.select(by('Binary').recid);
let e={detail:{text:'wrong'}};detailGrid.onCopy(e);assert(e.detail.text.includes('Samples = ['+array.join(', ')+']'));assert(e.detail.text.includes('Binary = '+hex));assert(!e.detail.text.includes('…'));
console.log('PASS model identity, typed binary, escaped render, bounded preview, complete single/multi-select native copy');
`,c);
// A queued dialog close must never clear a newly opened draft.
const closeLine=mod.split('\n').find(x=>x.startsWith("$('cancelSettings').onclick="));
const ui={settingsDialog:{open:true},cancelSettings:{}},state=vm.createContext({$:id=>ui[id],draft:{open:true},draftRuntimeTrust:{js:'yes'},disposeSettingsGrid(){throw Error('must not dispose reopened settings')}});
vm.runInContext(closeLine,state);ui.settingsDialog.onclose();assert.equal(state.draft.open,true);assert.equal(state.draftRuntimeTrust.js,'yes');
console.log('PASS stale close event preserves reopened Settings draft');
