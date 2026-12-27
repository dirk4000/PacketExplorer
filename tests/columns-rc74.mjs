import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const draft=defaultConfig(),profile=draft.profiles[0];
draft.knownLua['myproto.payload']='Custom Lua payload';draft.knownLua['js.power.signal']='Power signal';draft.knownLua['custom.telemetry.speed']='Custom speed';draft.knownLua['trdp.data.c1001.speed']='Train speed';draft.virtuals.push({id:'cycle',expr:'frame.len',description:'Cycle length'});
const ua='opcua.parameters.nodes_to_write[0].data_value.value.value',dns='dns.answers[0].name',saved='opcua.parameters.nodes_to_read[123].node_id';
const luaFields=new Map([['myproto.payload','Custom Lua payload']]),observed=new Map([[ua,'OPC UA structured member'],[dns,'DNS answer name']]);
for(let i=0;i<1000;i++)observed.set('opcua.parameters.nodes_to_write['+i+'].node_id','OPC UA structured member');
profile.columns.push({field:saved,label:'Saved Node ID',width:180});
const cat=columnFieldCatalog(draft,luaFields,observed,profile.columns);
assert.equal(cat[0].key,'@number');
for(const k of ['@number','frame.len','trdp.comid','trdp.data.c1001.speed','myproto.payload','js.power.signal','custom.telemetry.speed','virtual.cycle','filter.id.trdp',ua,dns,saved])assert(cat.some(x=>x.key===k),k);
assert.equal(searchColumnFields(cat,ua)[0].key,ua);
assert(searchColumnFields(cat,'train speed').some(x=>x.key==='trdp.data.c1001.speed'));
assert(searchColumnFields(cat,'node_id','OPC UA').every(x=>x.category==='OPC UA'&&x.key.includes('node_id')));
assert.equal(searchColumnFields(cat,'unfindable_field_xyz').length,0);
assert.throws(()=>columnDraftValues('not.a.field','Title',120,cat),/Choose/);
assert.throws(()=>columnDraftValues(ua,'',120,cat),/title/);
for(const value of ['','-1','39','2001','1.5','NaN'])assert.throws(()=>columnDraftValues(ua,'good',value,cat),/Width/);
assert.deepEqual(columnDraftValues(ua,'  Write value  ','0',cat),{field:ua,label:'Write value',width:0});
// Exercise the production controller using a minimal DOM and W2UI adapter.
class Option{constructor(text,value){this.textContent=text;this.value=String(value)}}
class E{
 constructor(tag,attrs={},children=[]){this.tag=tag;this.children=[];this.dataset={};this.events={};this.classList={add(){}};this.disabled=false;this._value='';this._index=-1;Object.assign(this,attrs);this.append(...children)}
 append(...children){this.children.push(...children);if(this.tag==='select'&&this._index<0&&this.children.length)this.selectedIndex=0}
 replaceChildren(...children){this.children=[];this._index=-1;this._value='';this.append(...children)}
 get value(){return this.tag==='select'?(this.children[this._index]?.value??''):this._value}
 set value(v){this._value=String(v);if(this.tag==='select')this._index=this.children?.findIndex(x=>x.value===String(v))??-1}
 get selectedIndex(){return this._index}
 set selectedIndex(v){this._index=v}
 addEventListener(k,f){this.events[k]=f} focus(){this.focused=true}
 click(){if(!this.disabled)this.onclick?.()}
}
const node=(tag,attrs={},...children)=>new E(tag,attrs,children);
const button=(text,fn,title=text)=>node('button',{textContent:text,onclick:fn,title});
const registry={...compileRegistry(draft,luaFields),known:new Map([...compileRegistry(draft,luaFields).known,...observed])};
const body=new E('div'),module=html.split('<script type="module">')[1].split('</script>')[0],start=module.indexOf('function renderColumnEditor('),end=module.indexOf('function renderVirtualEditor(',start);
const src=module.slice(start,end);
const api=new Function('node','button','Option','draft','luaFields','registry','body','p',`
let settingsGrid=null,flushSettingsGrid=()=>{};
const packets=[{id:1,file:0,len:64,ts:1700000000,src:'10.0.0.1',dst:'10.0.0.2',proto:'OPC UA',info:'Write',f:{'frame.len':64,'${ua}':42.5}}],captures=[{name:'example.pcap'}],escapeHtml=String,note=text=>node('p',{textContent:text});
function mountSettingsGrid(host,options){const g={...options,destroyed:false,destroy(){this.destroyed=true}};settingsGrid=g;return g}
function showContext(){}
${src}
renderColumnEditor(body,p);return {get grid(){return settingsGrid},flush:()=>flushSettingsGrid()};
`)(node,button,Option,draft,luaFields,registry,body,profile);
function find(id,root=body){if(root.id===id)return root;for(const child of root.children??[]){if(typeof child==='object'){const x=find(id,child);if(x)return x}}}
const search=find('columnSearch'),available=find('columnAvailable'),active=find('columnActive'),category=find('columnCategory'),title=find('columnTitle'),width=find('columnWidth'),commit=find('columnCommit'),fresh=find('columnNew'),remove=find('columnRemove'),up=find('columnUp'),down=find('columnDown'),count=find('columnResultCount');
assert(commit.disabled);assert(available.children.length<=200);assert.equal(available.selectedIndex,-1);
search.value='write value xyz';search.oninput();assert.equal(available.children.length,0);assert(commit.disabled);assert.equal(count.textContent,'0 fields');
search.value=ua;search.oninput();assert.equal(available.value,ua);assert(!commit.disabled);assert(title.value.length>0);
title.value='Write value';width.value='77';const n=profile.columns.length;commit.click();assert.equal(profile.columns.length,n+1);
assert.deepEqual(profile.columns.at(-1),{field:ua,label:'Write value',width:77});
assert.equal(api.grid.records[0]['c'+n],'42.5');assert.equal(commit.textContent,'Update column');
title.value='Renamed';width.value='39';commit.click();assert.equal(profile.columns.at(-1).label,'Write value');
width.value='180';commit.click();assert.equal(profile.columns.at(-1).label,'Renamed');assert.equal(profile.columns.length,n+1);
up.click();assert.equal(profile.columns.at(-2).field,ua);down.click();assert.equal(profile.columns.at(-1).field,ua);
const current=api.grid;current.columns.unshift(current.columns.pop());current.columns[0].size='222px';current.onColumnDragEnd({done:f=>f()});
assert.equal(profile.columns[0].field,ua);assert.equal(profile.columns[0].width,222);assert.equal(width.value,'222');
fresh.click();assert(commit.disabled);category.value='TRDP';category.onchange();search.value='train speed';search.oninput();assert.equal(available.value,'trdp.data.c1001.speed');commit.click();assert.equal(profile.columns.at(-1).field,'trdp.data.c1001.speed');
active.value='0';active.onchange();assert.equal(title.value,'Renamed');assert.equal(width.value,'222');remove.click();assert(!profile.columns.some(x=>x.field===ua));assert(profile.columns.some(x=>x.field===saved));api.flush();validateConfig(draft,luaFields);
console.log('PASS production Columns controller: discover fields, descriptions, categories, bounded list, zero results, add/edit/width validation, live preview, reorder/resize, remove, profile validation and unavailable saved indexed field');
