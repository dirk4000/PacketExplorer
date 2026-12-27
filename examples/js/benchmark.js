// Benchmark: 4 numeric values on every matching 468-byte UDP payload.
// This models a fixed-layout industrial binary protocol without text parsing.
register({id:'bench',transport:'udp',workerSafe:true,ports:[32074],fields:['sequence','speed','flags','counter'],decode(v,emit){
    if(v.byteLength<12)return false;
    emit(0,v.getUint32(0));emit(1,v.getInt16(4)*0.1);emit(2,v.getUint16(6));emit(3,v.getUint32(8));
}});
