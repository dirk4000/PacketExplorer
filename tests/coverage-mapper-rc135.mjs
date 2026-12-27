/** Test the coverage oracle with genuine V8 data and corrupted/ambiguous inputs. */
import assert from 'node:assert/strict';import inspector from 'node:inspector';import vm from 'node:vm';
import {makeMapper,mergeSnapshots} from '../tools/coverage-map.mjs';
const source=`function qaCoverageCalled(flag) { if (flag) { return 12345; } else { return 54321; } }
function qaCoverageNeverCalled() { return "never executed coverage sentinel"; }
qaCoverageCalled(true);\n`;
const session=new inspector.Session();session.connect();
function post(m,p={}){let value,error;session.post(m,p,(e,r)=>{error=e;value=r});if(error)throw error;assert(value,m);return value}
post('Debugger.enable');post('Profiler.enable');post('Profiler.startPreciseCoverage',{callCount:true,detailed:true});
vm.runInThisContext(source,{filename:'qa-coverage-selftest.js'});
const script=post('Profiler.takePreciseCoverage').result.find(s=>s.url.endsWith('qa-coverage-selftest.js'));assert(script);
const mapper=makeMapper({test:source});mapper.add(post('Debugger.getScriptSource',{scriptId:script.scriptId}).scriptSource,script.functions);
const {hit,observed}=mapper.result.test;for(const [token,want] of [['return 12345',1],['return 54321',0],['return "never executed',0],['qaCoverageCalled(true)',1]]){const pos=source.indexOf(token);assert.equal(observed[pos],1,token);assert.equal(hit[pos],want,token)}
const snap=mapper.snapshot();assert.deepEqual(mergeSnapshots({test:source},[snap,snap]).result.test.hit,hit);
assert.throws(()=>mergeSnapshots({test:source+' '},[snap]),/identity mismatch/);
const duplicate='const repeatedCoverageSentinel = 1;\n';const ambiguous=makeMapper({one:duplicate+'extra 1',two:duplicate+'extra 2'});ambiguous.add(duplicate,[{ranges:[{startOffset:0,endOffset:duplicate.length,count:1}]}]);assert.equal(ambiguous.result.one.hit.some(Boolean),false);assert.equal(ambiguous.result.two.hit.some(Boolean),false);
post('Profiler.stopPreciseCoverage');session.disconnect();
console.log('PASS coverage mapper: actual V8 called/uncalled and taken/untaken paths; ambiguous source and stale identity rejected');
