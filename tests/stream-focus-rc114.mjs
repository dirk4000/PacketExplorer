import fs from 'node:fs';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
const lines=html.split('\n'),line=prefix=>{const s=lines.find(x=>x.startsWith(prefix));assert.ok(s,prefix);return s};
const open=line('let streamRequest=0;async function followOpen('),bind=line("$('streamDir').onchange=");
const result=await new Function('assert',`return (async()=>{
 const events=[],s={kind:'tcp',id:0,file:0},captures=[{name:'fixture.pcap'}],transport={flows:new Map([['tcp:0',s]])},unifiedTransport=transport;
 let currentStream,streamResult;
 const els={},$=id=>els[id]??={value:'tcp.stream == 0',textContent:'',focus(o){events.push(['focus',id,o.preventScroll])},showModal(){events.push(['open',id])},close(){events.push(['close',id])}};
 const status=()=>{},analysisFilter=async q=>{events.push(['apply',q]);return true},streamParts=async()=>({}),followRender=()=>events.push(['render']),exportStream=()=>{},copyField=()=>{},followPreviewText=()=>'',download=()=>{};
 ${open}
 ${bind}
 await followOpen(s);
 assert.deepEqual(events,[['apply','tcp.stream == 0'],['focus','filter',true],['open','streamDialog'],['render']]);
 $('streamFilter').onclick();
 assert.deepEqual(events.slice(-2),[['close','streamDialog'],['focus','filter',true]]);
 assert.equal($('filter').value,'tcp.stream == 0');
 // Closing a stream does not apply or overwrite a draft.
 $('filter').value='tcp.stream == ';$('streamFilter').onclick();
 assert.equal($('filter').value,'tcp.stream == ');
 return events;
})()`)(assert);
assert.equal(result.filter(e=>e[0]==='apply').length,1);
console.log('PASS production Follow Stream modal focus origin and Filter packets button handoff; draft retained (DOM adapter)');
