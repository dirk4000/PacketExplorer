// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
function psPortFormat(...a){const byteString=x=>{if(typeof x!=="string"){throw Error("Expected string format")}return x},str=x=>x===null?"nil":String(x),int=x=>{if(typeof x!=="bigint"&&!Number.isSafeInteger(x)){throw Error("Expected exact integer")}return x},numeric=x=>{if(typeof x!=="number"||!Number.isFinite(x)){throw Error("Expected number")}return x},stringLimit=x=>{if(x.length>8192){throw Error("String limit")}return x};if(!a.length){throw Error("Invalid string.format arguments")}const fmt=byteString(a[0]);let out="",arg=1;for(let i=0;i<fmt.length;i++){if(fmt[i]!=="%"){out+=fmt[i];continue}if(fmt[i+1]==="%"){i++;out+="%";continue}const m=fmt.slice(i).match(/^%([-+ #0]*)(\d{0,3})(?:\.(\d{0,3}))?([cdiuoxXfFeEgGsq])/);if(!m){throw Error("Unsupported string.format conversion")}i+=m[0].length-1;const flags=m[1],width=Number(m[2]||0),prec=m[3]===undefined?null:Number(m[3]||0),k=m[4],v=a[arg++];if(v===undefined||width>256||prec!==null&&prec>99){throw Error("Invalid string.format argument or width")}let text="",sign="",prefix="";if(k==="s"){text=str(v);if(prec!==null){text=text.slice(0,prec)}}else if(k==="q"){if(flags||width||prec!==null){throw Error("Modifiers not allowed for %q")}if(typeof v==="string"){text='"';for(const c of byteString(v)){const n=c.charCodeAt(0);text+=c==='"'||c==="\\"?"\\"+c:n<32||n>=127?"\\"+String(n).padStart(3,"0"):c}text+='"'}else{text=str(v)}}else if(k==="c"){const n=int(v);if(n<0||n>255){throw Error("Invalid byte")}text=String.fromCharCode(Number(n))}else if("diuoxX".includes(k)){let n=BigInt(int(v));const signed=k==="d"||k==="i";if(signed&&n<0n){sign="-";n=-n}else if(!signed){n=BigInt.asUintN(64,n)}if(signed&&!sign){sign=flags.includes("+")?"+":flags.includes(" ")?" ":""}text=n.toString(k==="o"?8:k==="x"||k==="X"?16:10);if(prec===0&&n===0n){text=""}if(prec!==null){text=text.padStart(prec,"0")}if(flags.includes("#")){if(k==="o"&&!text.startsWith("0")){prefix="0"}if((k==="x"||k==="X")&&n!==0n){prefix=k==="X"?"0X":"0x"}}if(k==="X"){text=text.toUpperCase()}}else{let n=numeric(v);sign=n<0||Object.is(n,-0)?"-":flags.includes("+")?"+":flags.includes(" ")?" ":"";n=Math.abs(n);const d=prec??6,lo=k.toLowerCase();if(lo==="f"){if(n>=1e21){throw Error("Large fixed-point format unsupported")}text=n.toFixed(d)}else if(lo==="e"){text=n.toExponential(d)}else{const q=Math.max(1,d),e=Number(n.toExponential(q-1).split("e")[1]);text=e<-4||e>=q?n.toExponential(q-1):n.toFixed(Math.max(0,q-1-e));if(!flags.includes("#")){text=text.replace(/(\.\d*?[1-9])0+(?=e|$)|\.0+(?=e|$)/,"$1")}}if(flags.includes("#")&&!text.includes(".")){text=text.replace(/e|$/,"."+"$&")}text=text.replace(/e([+-])(\d+)$/,(m,s,n)=>"e"+s+n.padStart(2,"0"));if(k===k.toUpperCase()){text=text.toUpperCase()}}let z=sign+prefix+text;const padding=Math.max(0,width-z.length);if(flags.includes("-")){z+=" ".repeat(padding)}else if(flags.includes("0")&&"diuoxXfFeEgG".includes(k)&&(!"diuoxX".includes(k)||prec===null)){z=sign+prefix+"0".repeat(padding)+text}else{z=" ".repeat(padding)+z}out=stringLimit(out+z)}return stringLimit(out)}

psPrint("Registered", "DEBUG_PRINT");

register({
    id: "debug_print", transport: "udp", ports: [32457],
    workerSafe: true, // stateless decoder; review before enabling
    fields: [{"name":"offset","description":"Offset"}],
    decode(tvb, emit, meta, tree) {
        psPrint("Frame", meta.frame, "Length", tvb.byteLength);
        if (tvb.byteLength < 2) {
            psPrint("Not enough bytes");
            return false; // Lua return 0: reject this payload
        }
        let offset = tvb.getUint16(0, false);
        psPrint(psPortFormat("offset=0x%04X", offset));
        emit(0, tvb.getUint16(0, false), 0, 2, tree);
        return tvb.byteLength !== 0;
    }
});

// Original Lua source (retained for review):
// local p = Proto("debug_print", "Debug print example")
// local f = ProtoField.uint16("debug_print.offset", "Offset")
// p.fields = { f }
// print("Registered", p.name)
// 
// function p.dissector(tvb, pinfo, tree)
//     print("Frame", pinfo.number, "Length", tvb:len())
//     if tvb:len() < 2 then
//         print("Not enough bytes")
//         return 0
//     end
//     local offset = tvb(0, 2):uint()
//     print(string.format("offset=0x%04X", offset))
//     tree:add(f, tvb(0, 2))
//     return tvb:len()
// end
// 
// DissectorTable.get("udp.port"):add(32457, p)
// 
