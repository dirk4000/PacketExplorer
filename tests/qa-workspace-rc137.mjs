/** Execute the real workspace restore and timeline navigation routines in a minimal DOM/storage adapter. */
import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
const core=html.match(/<script id="core">([\s\S]*?)<\/script>/)[1];
const grab=(a,b)=>{const i=html.indexOf(a),j=html.indexOf(b,i+1);assert(i>=0&&j>i,a);return html.slice(i,j)};
const adapter=`
const noop=()=>{},elements=new Map(),$=id=>{if(!elements.has(id))elements.set(id,{checked:true,value:'',hidden:true,close:noop});return elements.get(id)};
const document={querySelectorAll:()=>[]},confirm=()=>true,localStorage={setItem:noop},pluginKey='plugins',customKey='custom';
let liveSocket=null,liveLoading=false,busy=false,config,plugins,customDefs,customProject,ctRules,syncModels=new Map(),syncRoot,referenceFrame,navState,packetSortCache,virtualDirty,bundlePending=true;
const livePending=()=>false,compileCustom=()=>({catalog:[]}),compileXmlProjects=noop,copyConfig=structuredClone,refreshRegistry=noop,refreshSelectors=noop,syncColumns=noop,ctSave=noop,persist=noop,reloadPlugins=async()=>{};
const importScopes=new Map(),wsAnnotationOverrides=new Map(),modelKeys=new Map(),packetStores={fields:{columns:new Map()}},coSettings={cross:false},syncFields=noop,refreshReference=noop,invalidatePostings=noop;
let captures=[],packets=[],view=[],selected=null,selectedMessage=null,selectedSduIndex=null,frameContext=null,page=0,gridSelected=null,failFilter=false,report='';
const status=noop,fmt=String,bundleMessage=s=>report=s,setBusy=b=>busy=b,tick=async()=>{};
const replaceCaptureState=()=>{captures=[];packets=[];view=[];selected=null;gridSelected=null;frameContext=null;report='';bundlePending=true};
const addCaptures=async cs=>{captures=cs.map(source=>({source,count:2}));packets=cs.flatMap((source,file)=>[1,2].map(n=>({file,id:file*2+n,f:{'frame.source_number':n}})))};
const applyFilter=async()=>{assert.equal(busy,true);view=packets.filter(p=>p.id%2===1);return !failFilter};
const packetDisplayView=()=>frameContext?.rows??view,renderPage=noop,grid={selectNone:()=>gridSelected=null,select:id=>gridSelected=id,get:()=>0,scrollIntoView:noop},selectPacket=id=>selected=id;
`;
const ctx=vm.createContext({console,assert,structuredClone,TextEncoder,TextDecoder,performance});vm.runInContext(core,ctx);
await vm.runInContext('(async()=>{'+adapter+grab('function wsFrame(','async function wsSnapshot(')+grab('async function wsRestore(','\nlet liveSocket=')+grab('function jumpTimeline(','function openGotoFrame(')+`
 const make=selected=>({cs:[{},{}],ps:[],defs:[],workspace:{config:defaultConfig(),captures:[{count:2,annotations:[]},{count:2,annotations:[]}],selected,reference:null,root:null,models:[],filter:'udp',fileFilter:'',rules:[],navigation:null}});
 for(const [ref,id,hidden] of [[{capture:1,source:1},3,false],[{capture:1,source:2},4,true],[null,null,false]]) {
  await wsRestore(make(ref));assert.equal(busy,false);assert.equal(selected,id);assert.equal(gridSelected,id);assert.equal(!!frameContext,hidden);assert.equal(view.map(p=>p.id).join(','),'1,3');assert.equal(report,'Analysis workspace restored.');assert.equal(bundlePending,null);
 }
 await assert.rejects(wsRestore(make({capture:0,source:99})),/Saved frame is not loaded/);assert.equal(busy,false);assert.equal(report,'');
 failFilter=true;await assert.rejects(wsRestore(make({capture:0,source:1})),/display filter/);assert.equal(busy,false);assert.equal(report,'');
 busy=true;assert.equal(jumpTimeline(1),false);assert.equal(selected,null);busy=false;
 console.log('PASS RC137 workspace selection: visible, hidden context, empty, missing, filter failure, public busy guard');
})()`,ctx);
