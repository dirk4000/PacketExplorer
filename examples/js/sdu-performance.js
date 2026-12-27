// RC108 synthetic benchmark protocol: uint32 sequence, repeated uint8 ID/value.
register({id:'sduperf',transport:'udp',ports:[32109],workerSafe:true,sdus:true,
 fields:['id','value','sequence'],
 decode(v,e,m,t){
  if(v.byteLength<8||(v.byteLength-4)%2)return false;
  const root=t.addSDU('Container',0,v.byteLength);
  root.add(2,v.getUint32(0),0,4);
  for(let off=4,i=0;off<v.byteLength;off+=2,i++){
   const item=root.addSDU('Item '+i,off,2);
   item.add(0,v.getUint8(off),off,1);
   item.add(1,v.getUint8(off+1),off+1,1);
  }
  return true;
 }});
