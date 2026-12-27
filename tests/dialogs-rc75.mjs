import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
const dialogs=[...html.matchAll(/<dialog\b[^>]*\bid="([^"]+)"[^>]*>([\s\S]*?)<\/dialog>/g)];
assert.equal(dialogs.length,38);assert.equal(new Set(dialogs.map(x=>x[1])).size,dialogs.length);
for(const [,id,body] of dialogs){assert.match(body,/<h[23]\b/,id+' heading');assert.match(body,/<button\b/,id+' action')}
const tcp=dialogs.find(x=>x[1]==='tcpPerfDialog')[2];for(const k of ['tcpPerfSearch','tcpPerfScope','tcpPerfIssues','tcpPerfGrid','tcpPerfDirection','tcpPerfMode','tcpPerfLegend','tcpPerfPlot','tcpPerfDetails','tcpPerfQuality','tcpPerfGoto','tcpPerfFilter','tcpPerfCSV'])assert.equal((tcp.match(new RegExp('id="'+k+'"','g'))||[]).length,1,k);
const els=new Map();const el=id=>{if(!els.has(id))els.set(id,{value:({tcpPerfScope:'all',tcpPerfIssues:'all',tcpPerfDirection:'0'})[id]??'',textContent:'',disabled:false,options:[{},{}],children:[],replaceChildren(...a){this.children=a},append(...a){this.children.push(...a)}});return els.get(id)};
let calls=0,draws=0;const rows=[],flows=new Map(),packets=[],view=[];
const scope={$:el,tcpPerfRows:rows,tcpPerfData:[],tcpPerfSelected:null,tcpPerfGrid:null,tcpPerfZoom:null,tcpPerfCursor:null,view,captures:[{name:'capture'}],unifiedTransport:{flows},packets,fmt:String,escapeHtml:String,streamDirection:(_,p)=>p.dir,eventId:e=>e.recid,makeTable(){calls++;return {select(id){this.sel=id}}},tableRows(g,r){g.records=r},tcpPerfDraw(){draws++},document:{createElement:()=>({})}};
vm.createContext(scope);vm.runInContext(html.slice(html.indexOf('const tcpPfmt='),html.indexOf('function tcpPerfDraw()')),scope);
const dir={packets:10,wire:100,unique:80,acked:70,retrans:20,retransFrames:2,fast:1,dups:1,zero:0,full:0,rtts:2,rttSum:30,rttMin:10,rttMax:20,peak:45,unseen:0,syn:true};
rows.push({id:0,file:0,a:'A',b:'B',first:0,last:2,dirs:[dir,{...dir,retransFrames:0,zero:0,full:0,syn:false}]},{id:1,file:0,a:'C',b:'D',first:0,last:1,dirs:[{...dir,retransFrames:0,full:2},{...dir,retransFrames:0}]});
for(let i=0;i<2;i++){const p={id:i+1,ts:0.1,dir:i,f:{'tcp.analysis.direction':i,'tcp.analysis.rtt_ms':10,'tcp.len':25,'reassembly.tcp.stream':i}};packets.push(p);flows.set('tcp:'+i,{a:rows[i].a,b:rows[i].b,packets:[p]})}
scope.tcpPerfRender();assert.equal(calls,1);assert.equal(scope.tcpPerfGrid.records.length,2);assert.equal(scope.tcpPerfGrid.sel,1);assert.equal(scope.tcpPerfSelected.id,0);assert.match(el('tcpPerfSummary').textContent,/2 of 2 streams/);assert.equal(el('tcpPerfCSV').disabled,false);
const metrics=scope.tcpPerfMetrics(rows[0],0,[{dir:1,f:{'tcp.analysis.rtt_ms':10}},{dir:1,f:{'tcp.analysis.rtt_ms':20}}]);assert.equal(metrics.find(x=>x[0]==='Avg throughput')[1],'0.40 kbit/s');assert.equal(metrics.find(x=>x[0]==='P50 / P95')[1],'10.00 ms / 20.00 ms');assert.equal(metrics.find(x=>x[0]==='Retransmissions')[2],true);
scope.tcpPerfZoom=[0,1];el('tcpPerfIssues').value='retrans';scope.tcpPerfRender();assert.equal(calls,1);assert.equal(draws,1);assert.equal(scope.tcpPerfGrid.records.length,1);assert.equal(scope.tcpPerfZoom[1],1);
el('tcpPerfIssues').value='window';scope.tcpPerfRender();assert.equal(scope.tcpPerfSelected.id,1);assert.equal(scope.tcpPerfZoom,null);
el('tcpPerfIssues').value='partial';scope.tcpPerfRender();assert.equal(scope.tcpPerfSelected.id,0);
el('tcpPerfSearch').value='no matches';scope.tcpPerfRender();assert.equal(scope.tcpPerfSelected,null);assert.equal(el('tcpPerfCSV').disabled,true);assert.equal(el('tcpPerfGoto').disabled,true);
el('tcpPerfSearch').value='';el('tcpPerfScope').value='view';el('tcpPerfIssues').value='all';view.push(packets[1]);scope.tcpPerfRender();assert.equal(scope.tcpPerfSelected.id,1);
console.log('PASS 38 static dialog headings/actions; TCP stream scope/issues/search, preserved selection/zoom, empty state, real direction metrics');
