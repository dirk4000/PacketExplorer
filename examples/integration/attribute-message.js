// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
// Lua numeric for: evaluate bounds once and retain the migration loop limit.
function psPortValidLoop(first, last, step) {
    return Number.isSafeInteger(first) && Number.isSafeInteger(last)
        && Math.abs(last - first) / Math.abs(step) <= 65536;
}

function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

function psPortFormat(...a){const byteString=x=>{if(typeof x!=="string"){throw Error("Expected string format")}return x},str=x=>x===null?"nil":String(x),int=x=>{if(typeof x!=="bigint"&&!Number.isSafeInteger(x)){throw Error("Expected exact integer")}return x},numeric=x=>{if(typeof x!=="number"||!Number.isFinite(x)){throw Error("Expected number")}return x},stringLimit=x=>{if(x.length>8192){throw Error("String limit")}return x};if(!a.length){throw Error("Invalid string.format arguments")}const fmt=byteString(a[0]);let out="",arg=1;for(let i=0;i<fmt.length;i++){if(fmt[i]!=="%"){out+=fmt[i];continue}if(fmt[i+1]==="%"){i++;out+="%";continue}const m=fmt.slice(i).match(/^%([-+ #0]*)(\d{0,3})(?:\.(\d{0,3}))?([cdiuoxXfFeEgGsq])/);if(!m){throw Error("Unsupported string.format conversion")}i+=m[0].length-1;const flags=m[1],width=Number(m[2]||0),prec=m[3]===undefined?null:Number(m[3]||0),k=m[4],v=a[arg++];if(v===undefined||width>256||prec!==null&&prec>99){throw Error("Invalid string.format argument or width")}let text="",sign="",prefix="";if(k==="s"){text=str(v);if(prec!==null){text=text.slice(0,prec)}}else if(k==="q"){if(flags||width||prec!==null){throw Error("Modifiers not allowed for %q")}if(typeof v==="string"){text='"';for(const c of byteString(v)){const n=c.charCodeAt(0);text+=c==='"'||c==="\\"?"\\"+c:n<32||n>=127?"\\"+String(n).padStart(3,"0"):c}text+='"'}else{text=str(v)}}else if(k==="c"){const n=int(v);if(n<0||n>255){throw Error("Invalid byte")}text=String.fromCharCode(Number(n))}else if("diuoxX".includes(k)){let n=BigInt(int(v));const signed=k==="d"||k==="i";if(signed&&n<0n){sign="-";n=-n}else if(!signed){n=BigInt.asUintN(64,n)}if(signed&&!sign){sign=flags.includes("+")?"+":flags.includes(" ")?" ":""}text=n.toString(k==="o"?8:k==="x"||k==="X"?16:10);if(prec===0&&n===0n){text=""}if(prec!==null){text=text.padStart(prec,"0")}if(flags.includes("#")){if(k==="o"&&!text.startsWith("0")){prefix="0"}if((k==="x"||k==="X")&&n!==0n){prefix=k==="X"?"0X":"0x"}}if(k==="X"){text=text.toUpperCase()}}else{let n=numeric(v);sign=n<0||Object.is(n,-0)?"-":flags.includes("+")?"+":flags.includes(" ")?" ":"";n=Math.abs(n);const d=prec??6,lo=k.toLowerCase();if(lo==="f"){if(n>=1e21){throw Error("Large fixed-point format unsupported")}text=n.toFixed(d)}else if(lo==="e"){text=n.toExponential(d)}else{const q=Math.max(1,d),e=Number(n.toExponential(q-1).split("e")[1]);text=e<-4||e>=q?n.toExponential(q-1):n.toFixed(Math.max(0,q-1-e));if(!flags.includes("#")){text=text.replace(/(\.\d*?[1-9])0+(?=e|$)|\.0+(?=e|$)/,"$1")}}if(flags.includes("#")&&!text.includes(".")){text=text.replace(/e|$/,"."+"$&")}text=text.replace(/e([+-])(\d+)$/,(m,s,n)=>"e"+s+n.padStart(2,"0"));if(k===k.toUpperCase()){text=text.toUpperCase()}}let z=sign+prefix+text;const padding=Math.max(0,width-z.length);if(flags.includes("-")){z+=" ".repeat(padding)}else if(flags.includes("0")&&"diuoxXfFeEgG".includes(k)&&(!"diuoxX".includes(k)||prec===null)){z=sign+prefix+"0".repeat(padding)+text}else{z=" ".repeat(padding)+z}out=stringLimit(out+z)}return stringLimit(out)}

register({
    id: "attrmsg", transport: "udp", ports: [32145],
    workerSafe: true, // stateless decoder; review before enabling
    columns: true,
    fields: [{"name":"attr_01","description":"Attribute 01"},{"name":"attr_02","description":"Attribute 02"},{"name":"attr_03","description":"Attribute 03"},{"name":"attr_04","description":"Attribute 04"},{"name":"attr_05","description":"Attribute 05"},{"name":"attr_06","description":"Attribute 06"},{"name":"attr_07","description":"Attribute 07"},{"name":"attr_08","description":"Attribute 08"},{"name":"attr_09","description":"Attribute 09"},{"name":"attr_10","description":"Attribute 10"},{"name":"attr_11","description":"Attribute 11"},{"name":"attr_12","description":"Attribute 12"},{"name":"attr_13","description":"Attribute 13"},{"name":"attr_14","description":"Attribute 14"},{"name":"attr_15","description":"Attribute 15"},{"name":"attr_16","description":"Attribute 16"},{"name":"attr_17","description":"Attribute 17"},{"name":"attr_18","description":"Attribute 18"},{"name":"attr_19","description":"Attribute 19"},{"name":"attr_20","description":"Attribute 20"},{"name":"attr_21","description":"Attribute 21"},{"name":"attr_22","description":"Attribute 22"},{"name":"attr_23","description":"Attribute 23"},{"name":"attr_24","description":"Attribute 24"},{"name":"attr_25","description":"Attribute 25"},{"name":"attr_26","description":"Attribute 26"},{"name":"attr_27","description":"Attribute 27"},{"name":"attr_28","description":"Attribute 28"},{"name":"attr_29","description":"Attribute 29"},{"name":"attr_30","description":"Attribute 30"},{"name":"attr_31","description":"Attribute 31"},{"name":"attr_32","description":"Attribute 32"},{"name":"attr_33","description":"Attribute 33"},{"name":"attr_34","description":"Attribute 34"},{"name":"attr_35","description":"Attribute 35"},{"name":"attr_36","description":"Attribute 36"},{"name":"attr_37","description":"Attribute 37"},{"name":"attr_38","description":"Attribute 38"},{"name":"attr_39","description":"Attribute 39"},{"name":"attr_40","description":"Attribute 40"},{"name":"attr_41","description":"Attribute 41"},{"name":"attr_42","description":"Attribute 42"},{"name":"attr_43","description":"Attribute 43"},{"name":"attr_44","description":"Attribute 44"},{"name":"attr_45","description":"Attribute 45"},{"name":"attr_46","description":"Attribute 46"},{"name":"attr_47","description":"Attribute 47"},{"name":"attr_48","description":"Attribute 48"},{"name":"attr_49","description":"Attribute 49"},{"name":"attr_50","description":"Attribute 50"},{"name":"attr_51","description":"Attribute 51"},{"name":"attr_52","description":"Attribute 52"},{"name":"attr_53","description":"Attribute 53"},{"name":"attr_54","description":"Attribute 54"},{"name":"attr_55","description":"Attribute 55"},{"name":"attr_56","description":"Attribute 56"},{"name":"attr_57","description":"Attribute 57"},{"name":"attr_58","description":"Attribute 58"},{"name":"attr_59","description":"Attribute 59"},{"name":"attr_60","description":"Attribute 60"},{"name":"attr_61","description":"Attribute 61"},{"name":"attr_62","description":"Attribute 62"},{"name":"attr_63","description":"Attribute 63"},{"name":"attr_64","description":"Attribute 64"},{"name":"count","description":"Attribute count"},{"name":"id","description":"Message ID"},{"name":"calculated","description":"Calculated value"}],
    decode(tvb, emit, meta, tree) {
        function checkedOffset(n) { if (!Number.isSafeInteger(n) || n < 0) throw new RangeError("Invalid Lua buffer offset"); return n; }
        if (tvb.byteLength < 3) {
            return;
        }
        let n = tvb.getUint8(2);
        if (n > 64 || tvb.byteLength < 3 + n * 2) {
            return;
        }
        let id = tvb.getUint16(0, false);
        meta.setColumn("protocol", "ATTR");
        meta.setColumn("info", psPortFormat("Message %04X", id));
        ((lua_n_1) => {
            meta.appendColumn("info", psPortFormat(" (%d attributes)", lua_n_1));
        })(n);
        let root = (checkTextRange(tvb, 0, -1), tree?.addSubtree("Attribute message", 0, -1));
        emit(65, tvb.getUint16(0, false), 0, 2, root);
        emit(64, tvb.getUint8(2), 2, 1, root);
        if (!psPortValidLoop(1, n, 1)) return false;
        for (let i = 1; i <= n; i++) {
            let message_item = (() => { switch (i) { case 1: { return emit(0, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 2: { return emit(1, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 3: { return emit(2, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 4: { return emit(3, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 5: { return emit(4, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 6: { return emit(5, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 7: { return emit(6, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 8: { return emit(7, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 9: { return emit(8, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 10: { return emit(9, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 11: { return emit(10, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 12: { return emit(11, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 13: { return emit(12, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 14: { return emit(13, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 15: { return emit(14, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 16: { return emit(15, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 17: { return emit(16, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 18: { return emit(17, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 19: { return emit(18, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 20: { return emit(19, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 21: { return emit(20, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 22: { return emit(21, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 23: { return emit(22, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 24: { return emit(23, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 25: { return emit(24, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 26: { return emit(25, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 27: { return emit(26, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 28: { return emit(27, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 29: { return emit(28, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 30: { return emit(29, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 31: { return emit(30, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 32: { return emit(31, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 33: { return emit(32, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 34: { return emit(33, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 35: { return emit(34, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 36: { return emit(35, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 37: { return emit(36, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 38: { return emit(37, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 39: { return emit(38, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 40: { return emit(39, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 41: { return emit(40, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 42: { return emit(41, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 43: { return emit(42, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 44: { return emit(43, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 45: { return emit(44, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 46: { return emit(45, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 47: { return emit(46, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 48: { return emit(47, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 49: { return emit(48, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 50: { return emit(49, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 51: { return emit(50, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 52: { return emit(51, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 53: { return emit(52, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 54: { return emit(53, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 55: { return emit(54, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 56: { return emit(55, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 57: { return emit(56, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 58: { return emit(57, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 59: { return emit(58, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 60: { return emit(59, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 61: { return emit(60, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 62: { return emit(61, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 63: { return emit(62, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 64: { return emit(63, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 65: { throw new RangeError("Field/range width mismatch"); } case 66: { return emit(65, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } case 67: { return emit(66, tvb.getUint16(checkedOffset((3 + (i - 1) * 2)), false), (3 + (i - 1) * 2), 2, root); } default: throw new RangeError("Unknown Lua field index"); } })();
            (message_item)?.appendText(" (raw)");
            let alias = message_item;
            (alias)?.setGenerated(false);
        }
        let message_item = ((value) => {     let message_item = emit(66, value, -1, 0, root);
            (message_item)?.setGenerated();
        return message_item;
         })((n * 2));
        (message_item)?.appendText(" bytes");
        meta.prependColumn("info", "RX ");
        meta.setColumn("info", (String(String(meta.getColumn("info"))) + String("!")));
    }
});

// Original Lua source (retained for review):
// -- Example: 64 dynamically registered attributes, columns and nested TreeItems.
// MAX_ATTR = 64
// local p = Proto('attrmsg','Attribute message')
// local fields = {}
// for i = 1, MAX_ATTR do
//     fields[i] = ProtoField.uint16(string.format('attrmsg.attr_%02d',i), string.format('Attribute %02d',i),base.DEC)
// end
// local count = ProtoField.uint8('attrmsg.count','Attribute count',base.DEC)
// local message_id = ProtoField.uint16('attrmsg.id','Message ID',base.DEC)
// local calculated = ProtoField.uint16('attrmsg.calculated','Calculated value',base.DEC)
// fields[MAX_ATTR+1] = count
// fields[MAX_ATTR+2] = message_id
// fields[MAX_ATTR+3] = calculated
// p.fields = fields
// local function describe(pi,n)
//     pi.cols.info:append(string.format(' (%d attributes)',n))
// end
// local function add_generated(t,f,value)
//     local message_item = t:add(f,nil,value)
//     message_item:set_generated()
//     return message_item
// end
// function p.dissector(tvb,pinfo,tree)
//     if tvb:len()<3 then return end
//     local n = tvb(2,1):uint()
//     if n > MAX_ATTR or tvb:len() < 3+n*2 then return end
//     local id = tvb(0,2):uint()
//     pinfo.cols.protocol = 'ATTR'
//     pinfo.cols.info = string.format('Message %04X',id)
//     describe(pinfo,n)
//     local root = tree:add(p,tvb(),'Attribute message')
//     root:add(message_id,tvb(0,2))
//     root:add(count,tvb(2,1))
//     for i=1,n do
//         local message_item = root:add(fields[i],tvb(3+(i-1)*2,2))
//         message_item:append_text(' (raw)')
//         local alias = message_item
//         alias:set_generated(false)
//     end
//     local message_item = add_generated(root,calculated,n*2)
//     message_item:append_text(' bytes')
//     pinfo.cols.info:prepend('RX ')
//     pinfo.cols.info = tostring(pinfo.cols.info) .. '!'
// end
// DissectorTable.get('udp.port'):add(32145,p)
// 
