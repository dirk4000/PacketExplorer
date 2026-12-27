export const arithmeticCode=`local p=Proto("widevec","Wide vector")
local a=ProtoField.uint64("widevec.q","Unsigned quotient")
local b=ProtoField.uint64("widevec.r","Unsigned remainder")
local c=ProtoField.int64("widevec.sq","Signed quotient")
local d=ProtoField.int64("widevec.sr","Signed remainder")
local e=ProtoField.uint64("widevec.product","Product")
p.fields={a,b,c,d,e}
function p.dissector(buf,pinfo,tree)
 local x=buf(0,8):uint64()
 local y=buf(8,8):uint64()
 local sx=Int64(x)
 local sy=Int64(y)
 tree:add(a,x/y)
 tree:add(b,x%y)
 tree:add(c,sx/sy)
 tree:add(d,sx%sy)
 tree:add(e,x*y)
end
DissectorTable.get("udp.port"):add(32093,p)`;
export function vectors(){
 let st=0x9e3779b97f4a7c15n;
 const rand=()=>{st=BigInt.asUintN(64,st*6364136223846793005n+1442695040888963407n);return st};
 const v=[0n,1n,2n,7n,0xffffffffn,0x100000000n,0x20000000000001n,0x7fffffffffffffffn,0x8000000000000000n,0xffffffffffffffffn];
 const pairs=v.flatMap(x=>v.slice(1).map(y=>[x,y]));for(let i=0;i<200;i++)pairs.push([rand(),rand()||1n]);
 return pairs.map(([x,y])=>{const b=Buffer.alloc(16);b.writeBigUInt64BE(x);b.writeBigUInt64BE(y,8);const sx=BigInt.asIntN(64,x),sy=BigInt.asIntN(64,y);
 return {bytes:b,expected:{'widevec.q':String(x/y),'widevec.r':String(x%y),'widevec.sq':String(BigInt.asIntN(64,sx/sy)),'widevec.sr':String(sx%sy),'widevec.product':String(BigInt.asUintN(64,x*y))}}});
}
