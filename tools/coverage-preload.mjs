/** Opt-in inspector collector, not loaded by PacketExplorer in production. */
import fs from 'node:fs';import inspector from 'node:inspector';import {sourceSections,makeMapper} from './coverage-map.mjs';
const target=process.env.PE_COVERAGE_OUTPUT;
if(target){
 const sections=sourceSections(fs.readFileSync(new URL('../index.html',import.meta.url),'utf8')),mapper=makeMapper(sections);
 const session=new inspector.Session();session.connect();const post=(method,params={})=>{let response,error;session.post(method,params,(e,r)=>{error=e;response=r});if(error)throw error;if(response===undefined)throw Error('Inspector command did not complete synchronously: '+method);return response};
 post('Debugger.enable');post('Profiler.enable');post('Profiler.startPreciseCoverage',{callCount:true,detailed:true});
 let done=false;process.on('beforeExit',()=>{if(done)return;done=true;
 try{const response=post('Profiler.takePreciseCoverage');
  for(const script of response.result){
   // Node internals and installed libraries cannot contribute application code.
   if(script.url.startsWith('node:')||script.url.includes('/node_modules/'))continue;
   try{const {scriptSource}=post('Debugger.getScriptSource',{scriptId:script.scriptId});if(scriptSource)mapper.add(scriptSource,script.functions)}catch(e){if(!String(e.message).includes('No script'))throw e}
  }
  fs.writeFileSync(target,JSON.stringify(mapper.snapshot()));post('Profiler.stopPreciseCoverage');session.disconnect();
 }catch(e){console.error('Coverage collector failed:',e);process.exitCode=1}
 });
}
