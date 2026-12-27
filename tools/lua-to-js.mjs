#!/usr/bin/env node
// Offline batch migration. Reads source and emits drafts; never executes either plugin.
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
const args=process.argv.slice(2);
if(args.length<3||args[0]!=='--out-dir'){
 console.error('Usage: node tools/lua-to-js.mjs --out-dir converted plugin.lua [other.lua ...] [module.lua ...]');
 process.exit(1);
}
const [,output,...inputs]=args;
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
const context=vm.createContext({});
for(const id of ['luaIR','luaPort']){
 const script=html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'));
 if(!script)throw Error('Missing '+id);vm.runInContext(script[1],context);
}
fs.mkdirSync(output,{recursive:true});let status=0;
const modules=[],entries=[];
for(const input of inputs){try{const name=path.basename(input),code=fs.readFileSync(input,'utf8');let ast;try{ast=context.psLuaParse(code,name,true)}catch{}if(ast?.at(-1)?.[0]==='return'){modules.push({name,code});console.log(`${input}: library, linked into requiring entries`)}else entries.push(input)}catch(e){console.error(`${input}: ${e.message}`);process.exit(1)}}
if(!entries.length){console.error('No entry dissector provided; include the Lua file that requires the module.');process.exit(1)}
for(const input of entries){try{
 if(!/\.lua$/i.test(input))throw Error('Expected .lua file');
 const dest=path.join(output,path.basename(input).replace(/\.lua$/i,'.js'));
 const result=context.psLuaToJs(fs.readFileSync(input,'utf8'),path.basename(input),modules);
 fs.writeFileSync(dest,result.code,{flag:'wx'});
 console.log(`${input} -> ${dest}: ${result.complete?'draft (review required)':result.issues.length+' unresolved issue(s)'}`);
 for(const warning of result.warnings)console.log(`  note line ${warning.line}: ${warning.message}`);
 for(const issue of result.issues)console.log(`  line ${issue.line}: ${issue.message}`);
 if(!result.complete)status=Math.max(status,2);
 }catch(e){console.error(`${input}: ${e.message}`);status=1;break;}}
process.exitCode=status;
