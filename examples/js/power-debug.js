// Standalone telemetry example (UDP 32000). Do not enable another JS
// decoder on the same port. Use examples/plugins/telemetry.pcap.
psLog.info('Power-user telemetry registered');
register({
 id:'powerdebug',transport:'udp',ports:[32000],workerSafe:true,
 fields:['sequence','value'],
 decode(view,emit,meta){
  if(view.byteLength<8){psLog.warn('Short telemetry',meta.frame,view.byteLength);return false}
  const sequence=view.getUint16(2);
  if(psDebug.enabled)psDebug('Header decoded',{view,sequence});
  const value=view.getFloat32(4,true);
  psLog.debug('Telemetry',sequence,value);
  if(psDebug.enabled)psDebug('Value decoded',{sequence,value});
  emit(0,sequence,2,2);emit(1,value,4,4);
 }
});
