// RC80: use Lua's own preload/require/cache semantics with an explicitly imported project.
function wasmoonProjectPlan(entries) {
  if (!Array.isArray(entries) || !entries.length || entries.length > 256) {
    throw Error("Invalid Lua project file count (1–256)");
  }
  const files = new Set(),
    modules = new Set(),
    plan = [];
  let total = 0;
  for (const e of entries) {
    if (
      !e ||
      typeof e.name !== "string" ||
      !e.name ||
      e.name.length > 512 ||
      /[\x00-\x1f\x7f\\]/.test(e.name) ||
      e.name.split("/").some((x) => !x || x === "." || x === "..") ||
      typeof e.code !== "string" ||
      e.code.length > 2097152
    ) {
      throw Error("Invalid Lua project file");
    }
    total += e.code.length;
    if (total > 8388608) {
      throw Error("Lua project source limit (8 Mi characters)");
    }
    if (files.has(e.name)) {
      throw Error("Duplicate Lua project file " + e.name);
    }
    files.add(e.name);
    let name = null;
    if (e.module) {
      name = e.name
        .replace(/\/init\.lua$/i, "")
        .replace(/\.lua$/i, "")
        .replace(/\//g, ".");
      if (!/^[A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)*$/.test(name) || name.length > 160) {
        throw Error("Invalid Lua module name " + e.name);
      }
      if (modules.has(name)) {
        throw Error("Duplicate Lua module " + name);
      }
      modules.add(name);
    }
    plan.push({ file: e.name, source: e.code, name, chunk: "@" + e.name });
  }
  if (!plan.some((e) => e.name === null)) {
    throw Error("No Lua entry file enabled");
  }
  return plan;
}
async function wasmoonLoadProject(
  lua,
  entries,
  printContext,
  activeFiles,
  loadedModules,
  dependencies
) {
  const plan = wasmoonProjectPlan(entries),
    fileMap = Object.create(null),
    fileStack = [],
    moduleFiles = new Map(plan.filter((e) => e.name !== null).map((e) => [e.name, e.file]));
  lua.global.set("__ps_project_enter", (file) => {
    fileStack.push(String(file));
    printContext.file = fileStack.at(-1);
  });
  lua.global.set("__ps_project_leave", (file, ok) => {
    if (ok) {
      activeFiles.add(String(file));
    }
    fileStack.pop();
    printContext.file = fileStack.at(-1) || "Legacy Lua";
  });
  lua.global.set("__ps_project_require", (name) => {
    const file = fileStack.at(-1);
    if (file && moduleFiles.has(name)) {
      if (!dependencies.has(file)) {
        dependencies.set(file, new Set());
      }
      dependencies.get(file).add(name);
    }
  });
  lua.global.set("__ps_project_loaded", (name) => loadedModules.add(String(name)));
  await lua.doString(
    "local builtin_require=require\nlocal loaded,preload=package.loaded,package.preload\nlocal modules,loading={},{}\nlocal can_load=true\n-- Use real Lua preload searcher only for project modules; do not fall through\n-- to arbitrary virtual paths or native loaders.\npackage.searchers={package.searchers[1]}\npackage.path='';package.cpath=''\nfunction __ps_project_add(name,source,chunk,file)\n assert(not modules[name] and loaded[name]==nil and preload[name]==nil,'Reserved or duplicate Lua module '..name)\n local f=assert(load(source,chunk,'t'))\n modules[name]=true\n preload[name]=function(...)\n  assert(can_load,'Lua module must be loaded during plugin initialization: '..name)\n  assert(not loading[name],'Cyclic require: '..name)\n  loading[name]=true\n  __ps_project_enter(file)\n  local result=table.pack(pcall(f,...))\n  loading[name]=nil\n  __ps_project_leave(file,result[1])\n  if not result[1] then error(result[2],0) end\n  -- With nil return, native require records true or module's package.loaded value.\n  -- False exports would cause repeated execution; reject explicitly.\n  assert(result[2]~=false and loaded[name]~=false,'Module must not export false: '..name)\n  __ps_project_loaded(name)\n  return table.unpack(result,2,result.n)\n end\nend\nfunction require(name)\n assert(type(name)=='string','Lua module name must be a string')\n if modules[name] then\n  assert(not loading[name],'Cyclic require: '..name)\n  __ps_project_require(name)\n  assert(can_load or loaded[name],'Lua module must be loaded during plugin initialization: '..name)\n elseif loaded[name]==nil or loaded[name]==false then\n  error('Missing Lua module '..name..' (enable its imported Module file)',2)\n end\n return builtin_require(name)\nend\nfunction __ps_project_finish()\n can_load=false\n __ps_project_add=nil\n __ps_project_finish=nil\nend"
  );
  // Preload all modules before any entry is executed, independent of picker ordering.
  for (const e of plan) {
    fileMap[e.chunk] = e.file;
    if (e.name === null) {
      continue;
    }
    lua.global.set("__ps_project_name", e.name);
    lua.global.set("__ps_project_source", e.source);
    lua.global.set("__ps_project_chunk", e.chunk);
    lua.global.set("__ps_project_file", e.file);
    await lua.doString(
      "__ps_project_add(__ps_project_name,__ps_project_source,__ps_project_chunk,__ps_project_file)"
    );
  }
  for (const e of plan) {
    if (e.name !== null) {
      continue;
    }
    fileStack.push(e.file);
    printContext.file = e.file;
    lua.global.set("__ps_project_source", e.source);
    lua.global.set("__ps_project_chunk", e.chunk);
    try {
      await lua.doString('assert(load(__ps_project_source,__ps_project_chunk,"t"))()');
      activeFiles.add(e.file);
    } finally {
      fileStack.pop();
      printContext.file = fileStack.at(-1) || "Legacy Lua";
    }
  }
  await lua.doString(
    "__ps_project_finish(); __ps_project_name=nil; __ps_project_source=nil; __ps_project_chunk=nil; __ps_project_file=nil"
  );
  return fileMap;
}
let tracePoints = [],
  traceCut = false;
let lua,
  handler,
  fields = {},
  protocols = Object.create(null),
  ports = {},
  printEnabled = false,
  printLines = [],
  printDropped = 0,
  printContext = {},
  detailItems = null,
  expertItems = null,
  probeInfo = null,
  detailBytes = 0,
  fieldInputs = null,
  fieldValuesCache = null,
  extractorLoading = false;
const tcpFraming = new Map(),
  extractors = new Set(),
  activeFiles = new Set(),
  loadedModules = new Set(),
  dependencies = new Map();
const root = "https://cdn.jsdelivr.net/npm/wasmoon@1.16.0/dist/";
self.onmessage = async ({ data: m }) => {
  let stage = m.kind;
  printEnabled = m.printEnabled === true;
  printLines = [];
  printDropped = 0;
  printContext = { stage: "initialization" };
  try {
    if (m.kind === "init") {
      tcpFraming.clear();
      stage = "Wasmoon JavaScript load";
      importScripts(m.assets?.js || root + "index.js");
      const lib = self.wasmoon || self.Wasmoon;
      if (!lib?.LuaFactory) {
        throw Error("Wasmoon global not found (expected upstream 1.16.0 index.js)");
      }
      stage = "Wasmoon WASM initialization";
      lua = await new lib.LuaFactory(m.assets?.wasm || root + "glue.wasm").createEngine({
        injectObjects: false,
      });
      stage = "Wasmoon compatibility shim";
      extractorLoading = true;
      lua.global.set("__ps_register_extractor", (name) => {
        if (
          !extractorLoading ||
          typeof name !== "string" ||
          name.length > 128 ||
          !/^(?:frame\.(?:number|source_number|len|cap_len|time_epoch|interface_id|section_number|link_type|capture_id)|trdp(?:\.(?:comid|sequence|dataset_length|version|msgtype|md(?:\.(?:reply_status|session_id|reply_timeout_us|src_uri|dst_uri))?))?|(?:eth|vlan|ip|ipv6|tcp|udp)(?:\.[A-Za-z0-9_]+)*)$/.test(
            name
          ) ||
          (!name.startsWith("frame.") &&
            /\.(?:analysis|reassembl\w*|time_\w+|payload|checksum\.status)(?:\.|$)/.test(name)) ||
          (extractors.size >= 128 && !extractors.has(name))
        ) {
          return false;
        }
        extractors.add(name);
        return true;
      });
      const fieldValues = (name) => {
        if (!fieldInputs || !extractors.has(name) || !Object.hasOwn(fieldInputs, name)) {
          return [];
        }
        if (fieldValuesCache.has(name)) {
          return fieldValuesCache.get(name);
        }
        const v = fieldInputs[name],
          values = (Array.isArray(v) ? v : [v])
            .slice(0, 256)
            .filter(
              (x) =>
                typeof x === "boolean" ||
                (typeof x === "number" && Number.isFinite(x)) ||
                (typeof x === "string" && x.length <= 4096)
            );
        fieldValuesCache.set(name, values);
        return values;
      };
      lua.global.set("__ps_field_count", (name) =>
        fieldInputs === null ? -1 : fieldValues(name).length
      );
      lua.global.set("__ps_field_value", (name, i) => fieldValues(name)[i - 1]);
      lua.global.set("__field", (k, d) => {
        k = String(k);
        if (!/^[a-zA-Z_][\w]*(?:\.[\w]+)+$/.test(k)) {
          throw Error("Field name requires namespace: " + k);
        }
        fields[k] = String(d || k);
      });
      lua.global.set("__ps_expert", (key, message, group, severity) => {
        if (!expertItems || expertItems.length >= 16) {
          return;
        }
        const e = {
          protocol: String(key).split(".")[0].slice(0, 128),
          key: String(key).slice(0, 128),
          message: String(message).slice(0, 512),
          group: String(group || "UNSPECIFIED")
            .toUpperCase()
            .slice(0, 64),
          severity: String(severity || "UNSPECIFIED")
            .toUpperCase()
            .slice(0, 32),
        };
        if (!expertItems.some((x) => JSON.stringify(x) === JSON.stringify(e))) {
          expertItems.push(e);
        }
      });
      lua.global.set(
        "__ps_tree_item",
        (text, depth, off, len, key, value, generated, hidden, group, severity, protocolRoot) => {
          if (!detailItems || detailItems.length >= 1024) {
            return;
          }
          depth = Number(depth);
          off = Number(off);
          len = Number(len);
          if (!Number.isSafeInteger(depth) || depth < 0 || depth > 128) {
            return;
          }
          if (
            !Number.isSafeInteger(off) ||
            !Number.isSafeInteger(len) ||
            off < 0 ||
            len < 0 ||
            off + len > detailBytes
          ) {
            off = -1;
            len = 0;
          }
          detailItems.push({
            text: String(text).slice(0, 4096),
            depth,
            off,
            len,
            key: key ? String(key) : undefined,
            value: ["string", "number", "boolean"].includes(typeof value) ? value : undefined,
            generated: generated === true,
            hidden: hidden === true,
            ...(protocolRoot === true ? { protocolRoot: true } : {}),
            ...(group || severity
              ? {
                  expert: {
                    group: String(group || ""),
                    severity: String(severity || ""),
                  },
                }
              : {}),
          });
        }
      );
      lua.global.set("__ps_protocol", (k) => {
        k = String(k);
        if (/^[A-Za-z_][\w]*(?:\.[\w]+)*$/.test(k) && !["protocol", "info"].includes(k)) {
          protocols[k] = "Protocol: " + k;
        }
      });
      lua.global.set("__ps_tcp_framing", (port, protocol) => {
        port = Number(port);
        if (protocol) {
          tcpFraming.set(port, String(protocol));
        } else {
          tcpFraming.delete(port);
        }
      });
      lua.global.set("__ps_desegment_request", (len, offset, consumed) => {
        probeInfo = { len, offset, consumed };
      });
      lua.global.set("__port", (proto, port) => {
        (ports[proto] ??= []).push(Number(port));
      });
      lua.global.set("__ps_print_enabled", () => printEnabled && printLines.length < 500);
      lua.global.set("__ps_print_drop", () => {
        if (printEnabled) {
          printDropped++;
        }
      });
      lua.global.set("__ps_print", (text) => {
        if (!printEnabled) {
          return;
        }
        if (printLines.length >= 500) {
          printDropped++;
          return;
        }
        printLines.push({
          engine: "Wasmoon",
          file: "Legacy Lua",
          ...printContext,
          text: String(text).slice(0, 2048),
        });
      });
      await lua.doString(
        "-- PacketExplorer Lua subset; only registered transport payloads, not Wireshark's full runtime.\nlocal callbacks={udp={},tcp={}};local framedTcp={};local activeInfo=nil\nDESEGMENT_ONE_MORE_SEGMENT=0x0fffffff;DESEGMENT_UNTIL_FIN=0x0ffffffe\nlocal protos, tables, protoNames={},{},{}\nlocal function checkint(n) assert(math.type(n)=='integer','integer required'); return n end\nlocal function unhex(s) s=s:gsub('[%s:]',''); assert(#s%2==0 and not s:find('[^%x]'),'invalid hex'); return (s:gsub('..',function(x)return string.char(tonumber(x,16))end)) end\nlocal function hex(s) return (s:gsub('.',function(x)return string.format('%02x',x:byte())end)) end\nlocal function slice(s,o,n) o=checkint(o or 0); n=checkint(n or (#s-o)); if n==-1 then n=#s-o end; assert(o>=0 and n>=0 and o<=#s and n<=#s-o,'Tvb bounds'); return s:sub(o+1,o+n) end\nlocal wideMT={__ps_wide64=true};wideMT.__index=wideMT\nlocal function isWide(v)return getmetatable(v)==wideMT end\nlocal function wide(v,unsigned)return setmetatable({_bits=v,_unsigned=unsigned},wideMT)end\nlocal function rawWide(v)\n if isWide(v) then return v._bits end\n assert(type(v)=='number' and math.tointeger(v) and (math.type(v)=='integer' or math.abs(v)<=9007199254740991),'64-bit operand requires exact integer or Int64/UInt64')\n return math.tointeger(v)\nend\nlocal function parseWide(v,u)\n assert(#v<=21 and v:match('^%-?%d+$'),'Invalid 64-bit decimal')\n local neg=v:sub(1,1)=='-';local d=neg and v:sub(2) or v;d=d:gsub('^0+','');if d=='' then d='0'end\n local max=neg and '9223372036854775808' or u and '18446744073709551615' or '9223372036854775807'\n assert(#d<#max or #d==#max and d<=max,'64-bit decimal out of range')\n local x=0;for i=1,#d do x=x*10+tonumber(d:sub(i,i)) end;return neg and -x or x\nend\nlocal function newWide(u,v,hi,...)\n assert(select('#',...)==0,'64-bit constructor argument count');if v==nil then v=0 end\n if hi~=nil then local lo=math.tointeger(v);hi=math.tointeger(hi);assert(lo and hi and lo>=0 and lo<=0xffffffff and hi>=-0x80000000 and hi<=0xffffffff,'64-bit high/low word out of range');return wide(lo|(hi<<32),u) end\n return wide(type(v)=='string' and parseWide(v,u) or rawWide(v),u)\nend\nwideMT.__tostring=function(a)return a._unsigned and string.format('%u',a._bits) or tostring(a._bits)end\nfunction wideMT:tonumber()return tonumber(tostring(self))+0.0 end\nfunction wideMT:higher()local h=self._bits>>32;return self._unsigned and h or (h>=0x80000000 and h-0x100000000 or h)end\nfunction wideMT:lower()return self._bits&0xffffffff end\nfunction wideMT:tohex(n)n=n or 16;assert(math.tointeger(n) and n~=0 and math.abs(n)<=16,'64-bit hex width must be 1..16');local s=string.format('%016x',self._bits):sub(-math.abs(n));return n<0 and s:upper() or s end\nlocal function endian(v)assert(v==nil or type(v)=='boolean','64-bit endian must be boolean');return v==false and '>' or '<'end\nfunction wideMT:encode(le)return string.pack(endian(le)..'i8',self._bits)end\nfunction wideMT:bswap()return wide((string.unpack('>i8',self:encode(true))),self._unsigned)end\nfunction wideMT:bnot()return wide(~self._bits,self._unsigned)end\nfor _,k in ipairs({'band','bor','bxor'})do wideMT[k]=function(o,...)local x=o._bits;for i=1,select('#',...) do local b=rawWide(select(i,...));if k=='band' then x=x&b elseif k=='bor' then x=x|b else x=x~b end end;return wide(x,o._unsigned)end end\nlocal function shift(o,k,n)\n assert(type(n)=='number' and math.tointeger(n) and n>=0 and n<=63,'64-bit shift count must be 0..63');n=math.tointeger(n)\n local x=o._bits;local z\n if k=='lshift' then z=x<<n elseif k=='rshift' then z=x>>n elseif k=='arshift' then z=x>>n;if x<0 and n>0 then z=z|(-1<<(64-n))end\n elseif k=='rol' then z=(x<<n)|(x>>(64-n))else z=(x>>n)|(x<<(64-n))end\n return wide(z,o._unsigned)\nend\nfor _,k in ipairs({'lshift','rshift','arshift','rol','ror'})do wideMT[k]=function(o,n)return shift(o,k,n)end end\nlocal function argsWide(a,b,mixed)\n local w=isWide(a) and a or b;assert(isWide(w),'64-bit operand required')\n assert(mixed or not (isWide(a) and isWide(b)) or a._unsigned==b._unsigned,'Mixed Int64/UInt64 requires explicit conversion')\n return rawWide(a),rawWide(b),w._unsigned\nend\nlocal function udiv(a,b)\n assert(b~=0,'64-bit division by zero');if a>=0 and b>0 then return a//b,a%b end\n if math.ult(a,b) then return 0,a end\n local q,r=0,0\n for i=63,0,-1 do local carry=r<0;r=(r<<1)|((a>>i)&1);if carry or not math.ult(r,b) then r=r-b;q=q|(1<<i)end end\n return q,r\nend\nlocal function sdiv(a,b)\n assert(b~=0,'64-bit division by zero')\n local q,r=a//b,a%b;if r~=0 and (a<0)~=(b<0) then q=q+1;r=r-b end;return q,r\nend\nwideMT.__unm=function(a)return wide(a._unsigned and a._bits or -a._bits,a._unsigned)end\nwideMT.__bnot=wideMT.bnot\nwideMT.__eq=function(a,b)return isWide(a) and isWide(b) and a._unsigned==b._unsigned and a._bits==b._bits end\nwideMT.__lt=function(a,b)local x,y,u=argsWide(a,b);return u and math.ult(x,y) or not u and x<y end\nwideMT.__le=function(a,b)local x,y,u=argsWide(a,b);return x==y or (u and math.ult(x,y) or not u and x<y)end\nfor _,k in ipairs({'add','sub','mul','div','idiv','mod','band','bor','bxor'})do\n wideMT['__'..k]=function(a,b)local x,y,u=argsWide(a,b,k=='band' or k=='bor' or k=='bxor');local z\n  if k=='add' then z=x+y elseif k=='sub' then z=x-y elseif k=='mul' then z=x*y\n  elseif k=='band' then z=x&y elseif k=='bor' then z=x|y elseif k=='bxor' then z=x~y\n  else local q,r;if u then q,r=udiv(x,y)else q,r=sdiv(x,y)end;if k=='mod' then z=r elseif k=='idiv' and not u and r~=0 and (x<0)~=(y<0) then z=q-1 else z=q end end\n  return wide(z,u)\n end\nend\nwideMT.__pow=function(a,b)\n local x,y,u=argsWide(a,b);if not u and y<0 then assert(x~=0,'64-bit zero to negative power');return wide(x==1 and 1 or x==-1 and (y&1~=0 and -1 or 1) or 0,u)end\n local r=1;while y~=0 do if y&1~=0 then r=r*x end;x=x*x;y=y>>1 end;return wide(r,u)\nend\nwideMT.__shl=function(a,b)assert(isWide(a),'64-bit shift requires left operand');return shift(a,'lshift',b)end\nwideMT.__shr=function(a,b)assert(isWide(a),'64-bit shift requires left operand');return shift(a,'rshift',b)end\nlocal function wideClass(u)\n local c={}\n c.new=function(...)return newWide(u,...)end\n c.min=function()return wide(u and 0 or math.mininteger,u)end\n c.max=function()return wide(u and -1 or math.maxinteger,u)end\n c.fromhex=function(h)assert(type(h)=='string' and #h>=1 and #h<=16 and h:match('^%x+$'),'Invalid 64-bit hex');return wide(tonumber(h,16),u)end\n c.decode=function(s,le)if type(s)~='string' or #s~=8 then return nil end;return wide((string.unpack(endian(le)..'i8',s)),u)end\n return setmetatable(c,{__call=function(_,...)return newWide(u,...)end})\nend\nUInt64=wideClass(true);Int64=wideClass(false)\nlocal nsMT={__ps_nstime=true}\nlocal function isNS(v)return getmetatable(v)==nsMT end\nlocal function nsInt(v) assert(type(v)=='number' and math.tointeger(v) and v>=-9007199254740991 and v<=9007199254740991,'NSTime requires exact integer');return math.tointeger(v)end\nlocal function norm(s,n)\n s=s+n//1000000000;n=n%1000000000\n if s<0 and n>0 then s=s+1;n=n-1000000000 end\n assert(s>=-9007199254740991 and s<=9007199254740991,'NSTime seconds exceed exact range')\n return s,n\nend\nlocal function ns(s,n,...) assert(select('#',...)==0,'NSTime argument count');s,n=norm(nsInt(s==nil and 0 or s),nsInt(n==nil and 0 or n));return setmetatable({_secs=s,_nsecs=n},nsMT)end\nnsMT.__index=function(t,k) if k=='secs' then return t._secs elseif k=='nsecs' then return t._nsecs elseif k=='tonumber' then return function(a)return a.secs+a.nsecs/1000000000 end end end\nnsMT.__newindex=function(t,k,v) assert(k=='secs' or k=='nsecs','Unsupported NSTime property');local s,n=norm(k=='secs' and nsInt(v) or t.secs,k=='nsecs' and nsInt(v) or t.nsecs);rawset(t,'_secs',s);rawset(t,'_nsecs',n)end\nnsMT.__tostring=function(t)return (t.secs<0 or t.nsecs<0) and string.format('-%d.%09d',math.abs(t.secs),math.abs(t.nsecs)) or string.format('%d.%09d',t.secs,t.nsecs)end\nnsMT.__add=function(a,b)assert(isNS(a) and isNS(b),'NSTime requires two time operands');local s,n=norm(a.secs+b.secs,a.nsecs+b.nsecs);return ns(s,n)end\nnsMT.__sub=function(a,b)assert(isNS(a) and isNS(b),'NSTime requires two time operands');local s,n=norm(a.secs-b.secs,a.nsecs-b.nsecs);return ns(s,n)end\nnsMT.__unm=function(a)return ns(-a.secs,-a.nsecs)end\nnsMT.__eq=function(a,b)return isNS(a) and isNS(b) and a.secs==b.secs and a.nsecs==b.nsecs end\nnsMT.__lt=function(a,b)assert(isNS(a) and isNS(b),'NSTime requires two time operands');return a.secs<b.secs or a.secs==b.secs and a.nsecs<b.nsecs end\nnsMT.__le=function(a,b)return a==b or a<b end\nNSTime=setmetatable({new=ns},{__call=function(_,...)return ns(...)end})\nlocal rangeMT, tvbMT, baMT={},{},{}; rangeMT.__index=rangeMT; tvbMT.__index=tvbMT; baMT.__index=baMT\nlocal function range(s,offset,source,parent,at)return setmetatable({data=s,physicalOffset=offset,source=source,parent=parent or s,at=at or 0},rangeMT)end\nlocal function tvb(s,offset,source)return setmetatable({data=s,physicalOffset=offset,source=source,parent=s,at=0},tvbMT)end\nlocal function ba(s)return setmetatable({data=s},baMT)end\nfor _,mt in ipairs({rangeMT,tvbMT,baMT}) do\n function mt:len()return #self.data end\n function mt:raw(o,n)return slice(self.data,o,n)end\n mt.__len=mt.len\nend\nfunction tvbMT:range(o,n)return range(slice(self.data,o,n),self.source and (self.physicalOffset+(o or 0)) or nil,self.source,self.parent,self.at+(o or 0))end\ntvbMT.__call=tvbMT.range\nrangeMT.range=tvbMT.range;rangeMT.__call=rangeMT.range\nfunction rangeMT:offset()return self.at end\nfunction rangeMT:tvb()return tvb(self.data,self.physicalOffset,self.source)end\nfunction rangeMT:bytes(...)assert(select('#',...)==0,'Unsupported TvbRange bytes encoding');return ba(self.data)end\nfor _,mt in ipairs({rangeMT,tvbMT}) do\n function mt:reported_len()return #self.data end\n function mt:captured_len()return #self.data end\n function mt:reported_length_remaining(o)o=checkint(o or 0);assert(o>=0 and o<=#self.data,'Tvb bounds');return #self.data-o end\nend\nfunction tvbMT:bytes(o,n)return ba(slice(self.data,o,n))end\nfunction rangeMT:string()return self.data end\nfunction rangeMT:stringz()return self.data:match('^[^%z]*')end\nlocal function integer(s,le,signed,large)\n assert(#s>=1 and #s<=(large and 8 or 4),'invalid integer width')\n local v=string.unpack((le and '<' or '>')..(signed and 'i' or 'I')..#s,s)\n return large and wide(v,not signed) or v\nend\nfor _,le in ipairs({false,true})do\n local pre=le and 'le_' or ''\n rangeMT[pre..'uint']=function(a)return integer(a.data,le,false,false)end\n rangeMT[pre..'int']=function(a)return integer(a.data,le,true,false)end\n rangeMT[pre..'uint64']=function(a)return integer(a.data,le,false,true)end\n rangeMT[pre..'int64']=function(a)return integer(a.data,le,true,true)end\n rangeMT[pre..'float']=function(a)assert(#a.data==4 or #a.data==8,'float width');return (string.unpack((le and '<' or '>')..(#a.data==4 and 'f' or 'd'),a.data))end\nend\nlocal function wireTime(r,le)\n assert(#r.data==4 or #r.data==8,'NSTime width must be 4 or 8')\n local s=string.unpack((le and '<' or '>')..'I4',r.data);local n=#r.data==8 and string.unpack((le and '<' or '>')..'I4',r.data,5) or 0\n assert(n<1000000000,'NSTime nanoseconds out of range');return ns(s,n)\nend\nENC_BIG_ENDIAN=0;ENC_LITTLE_ENDIAN=0x80000000;ENC_ASCII=0;ENC_NA=0;ENC_UTF_8=2;ENC_STR_HEX=0x02000000;ENC_SEP_NONE=0x10000;ENC_SEP_COLON=0x20000;ENC_SEP_DASH=0x40000;ENC_SEP_DOT=0x80000;ENC_SEP_SPACE=0x100000\nfunction rangeMT:nstime(enc)assert(enc==nil or enc==0 or enc==0x80000000,'Unsupported NSTime encoding');return wireTime(self,enc==0x80000000),#self.data end\nfunction rangeMT:le_nstime()return wireTime(self,true)end\nfunction rangeMT:bitfield(pos,len) pos=checkint(pos);len=checkint(len or 1);assert(pos>=0 and len>=1 and len<=32 and pos+len<=#self.data*8,'bitfield bounds');local v=0;for i=pos,pos+len-1 do v=(v<<1)|((self.data:byte(i//8+1)>>(7-i%8))&1)end;return v end\nlocal addrMT={__ps_address=true}\nlocal function isAddr(v)return getmetatable(v)==addrMT end\nlocal function addr(kind,raw)\n local t=kind=='ether' and 1 or kind=='ipv4' and 2 or kind=='ipv6' and 3 or 0\n assert(#raw==({[0]=0,6,4,16})[t],'Address width')\n local text=''\n if t==2 then text=table.concat({raw:byte(1,4)},'.') elseif t==1 then text=raw:gsub('.',function(c)return string.format('%02x:',c:byte())end):sub(1,-2)\n elseif t==3 then\n  local w={};for i=1,16,2 do w[#w+1]=string.unpack('>I2',raw,i) end\n  local best,len,i=0,1,1\n  while i<=8 do if w[i]~=0 then i=i+1 else local j=i;while j<=8 and w[j]==0 do j=j+1 end;if j-i>len then best,len=i,j-i end;i=j end end\n  for k=1,8 do w[k]=string.format('%x',w[k]) end\n  text=best==0 and table.concat(w,':') or table.concat(w,':',1,best-1)..'::'..table.concat(w,':',best+len,8)\n end\n return setmetatable({_kind=kind,_raw=raw,_text=text,_type=t},addrMT)\nend\naddrMT.__index=function(a,k) if k=='type' then return a._type elseif k=='type_name' then return ({[0]='AT_NONE','AT_ETHER','AT_IPv4','AT_IPv6'})[a._type] elseif k=='length' then return #a._raw end end\naddrMT.__newindex=function()error('Address properties are read-only')end\naddrMT.__tostring=function(a)return a._text end\naddrMT.__eq=function(a,b)return isAddr(a) and isAddr(b) and a._type==b._type and a._raw==b._raw end\naddrMT.__lt=function(a,b)assert(isAddr(a) and isAddr(b),'Address comparison requires two addresses');return a._type<b._type or a._type==b._type and a._raw<b._raw end\naddrMT.__le=function(a,b)return a==b or a<b end\nlocal function ipv4raw(s)\n assert(type(s)=='string','Invalid IPv4 literal')\n local a,b,c,d=s:match('^(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)$')\n assert(a and tonumber(a)<=255 and tonumber(b)<=255 and tonumber(c)<=255 and tonumber(d)<=255,'Invalid IPv4 literal')\n return string.char(tonumber(a),tonumber(b),tonumber(c),tonumber(d))\nend\nlocal function ip6raw(s)\n assert(type(s)=='string' and #s<=64,'Invalid IPv6 literal')\n if s:find('.',1,true) then local prefix,tail=s:match('^(.*:)([^:]+)$');assert(prefix,'Invalid IPv6 literal');local a,b,c,d=ipv4raw(tail):byte(1,4);s=prefix..string.format('%x:%x',a*256+b,c*256+d) end\n local pos=s:find('::',1,true)\n local function parts(x)\n  local out={};if #x==0 then return out end\n  assert(x:sub(1,1)~=':' and x:sub(-1)~=':' and not x:find('::',1,true),'Invalid IPv6 literal')\n  for v in x:gmatch('[^:]+') do assert(#v<=4 and v:match('^%x+$'),'Invalid IPv6 literal');out[#out+1]=string.pack('>I2',tonumber(v,16)) end\n  return out\n end\n local a=parts(pos and s:sub(1,pos-1) or s);local b=pos and parts(s:sub(pos+2)) or {}\n if pos then assert(#a+#b<8,'Invalid IPv6 literal');return table.concat(a)..string.rep(string.char(0),2*(8-#a-#b))..table.concat(b) end\n assert(#a==8,'Invalid IPv6 literal');return table.concat(a)\nend\nlocal function etherraw(s)\n assert(type(s)=='string' and #s==17 and s:match('^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$'),'Invalid Ethernet literal');return unhex(s)\nend\nAddress={ip=function(s)return addr('ipv4',ipv4raw(s))end,ipv6=function(s)return addr('ipv6',ip6raw(s))end,ether=function(s)return addr('ether',etherraw(s))end}\nlocal function inputAddr(value,kind)\n if type(value)~='string' or value=='' then return addr('none','') end\n local f=kind=='ether' and Address.ether or kind=='ipv4' and Address.ip or kind=='ipv6' and Address.ipv6 or (value:find(':',1,true) and Address.ipv6 or Address.ip)\n local ok,v=pcall(f,value);return ok and v or addr('none','')\nend\nlocal function typedFieldAddress(name,v)\n local k,part=name:match('^(%w+)%.(%a+)$')\n if type(v)=='string' and (part=='src' or part=='dst' or part=='addr') and (k=='ip' or k=='ipv6' or k=='eth') then return inputAddr(v,k=='ip' and 'ipv4' or k=='eth' and 'ether' or 'ipv6') end\n return v\nend\nfunction rangeMT:ipv4()return addr('ipv4',self.data)end\nfunction rangeMT:le_ipv4()return addr('ipv4',self.data:reverse())end\nfunction rangeMT:ipv6()return addr('ipv6',self.data)end\nfunction rangeMT:ether()return addr('ether',self.data)end\nByteArray={new=function(s,raw)return ba(raw and s or unhex(s or ''))end}\nsetmetatable(ByteArray,{__call=function(_,...)return ByteArray.new(...)end})\nfunction baMT:tohex(lower,sep)\n if sep==nil then sep='' end;assert(type(sep)=='string' and #sep<=16 and #self.data*(2+#sep)<=8192,'ByteArray hex limit')\n local h=hex(self.data);if not lower then h=h:upper()end\n if sep~='' then local parts={};for i=1,#h,2 do parts[#parts+1]=h:sub(i,i+1)end;return table.concat(parts,sep) end;return h\nend\nbaMT.toHex=baMT.tohex\nbaMT.__tostring=function(a)return a:tohex()end\nfunction baMT:get_index(i)return slice(self.data,i,1):byte()end\nfunction baMT:set_index(i,v) slice(self.data,i,1);self.data=self.data:sub(1,i)..string.char(v)..self.data:sub(i+2)end\nfunction baMT:subset(o,n)return ba(slice(self.data,o,n))end\nfunction baMT:append(a)self.data=self.data..a.data end\nfunction baMT:prepend(a)self.data=a.data..self.data end\nfunction baMT:tvb()return tvb(self.data)end\nbaMT.__concat=function(a,b)return ba(a.data..b.data)end\nbase={NONE=0,DEC=10,HEX=16,OCT=8,DEC_HEX=100,HEX_DEC=101,ASCII=0,DOT=0,DASH=0,COLON=0,SPACE=0,LOCAL='local',UTC='utc',DOY_UTC='doy_utc'}\nProtoField={};ftypes={}\nlocal fieldMT={}\nlocal fieldInfoMT={__call=function(f)return f.value end,__tostring=function(f)return tostring(f.value)end}\nlocal function newExtractor(name)\n assert(__ps_register_extractor and __ps_register_extractor(name),'Unsupported Field.new field or callback-time registration')\n return setmetatable({name=name,display=name},{__tostring=function(f)return f.name end,__call=function(f)\n  assert(__ps_field_count and __ps_field_count(name)>=0,'Field extractor requires packet callback')\n  local values={};for i=1,__ps_field_count(name) do local v=typedFieldAddress(name,__ps_field_value(name,i));values[i]=setmetatable({name=name,value=v,label=tostring(v),display=tostring(v)},fieldInfoMT) end\n  return table.unpack(values)\n end})\nend\nField=setmetatable({new=newExtractor},{__call=function(_,name)return newExtractor(name)end})\nlocal function field(kind,k,label,mask) if kind=='oid' or kind=='rel_oid' or kind=='eui64' or kind=='uint_bytes' then assert(mask==nil or mask==0,'Unsupported field mask')end;assert(type(k)=='string','field abbreviation required');__field(k,label or k);if mask~=nil and (kind=='uint64' or kind=='int64') then if type(mask)=='string' then if mask:sub(1,2):lower()=='0x' then mask=UInt64.fromhex(mask:sub(3))._bits else mask=parseWide(mask,true)end else mask=rawWide(mask)end else assert(mask==nil or (math.type(mask)=='integer' and mask>=0 and mask<=0xffffffff),'unsupported bitmask')end;return setmetatable({key=k,kind=kind,mask=mask,label=label or k},fieldMT)end\nfor _,kind in ipairs({'uint8','uint16','uint24','uint32','uint64','int8','int16','int24','int32','int64','float','double','string','stringz','bytes','ipv4','ipv6','ether','guid','bool','oid','rel_oid','eui64','uint_bytes'})do\n ftypes[kind:upper()]=kind\n ProtoField[kind]=function(k,label,baseOrWidth,values,mask) return field(kind,k,label,mask)end\nend\nftypes.ABSOLUTE_TIME='absolute_time';ftypes.RELATIVE_TIME='relative_time'\nProtoField.absolute_time=function(k,label,display,description)assert(display==nil or display==base.LOCAL or display==base.UTC or display==base.DOY_UTC,'Invalid ProtoField time options');return field('absolute_time',k,label)end\nProtoField.relative_time=function(k,label,description)return field('relative_time',k,label)end\nftypes.BOOLEAN='bool';ftypes.IPv4='ipv4';ftypes.IPv6='ipv6';ftypes.CHAR='uint8';ProtoField.char=ProtoField.uint8\nframetype={NONE=0,REQUEST=1,RESPONSE=2,ACK=3,DUP_ACK=4};ftypes.FRAMENUM='framenum'\nProtoField.framenum=function(k,label,base,relation,mask)assert((base==nil or base==0) and (relation==nil or math.type(relation)=='integer' and relation>=0 and relation<=4) and (mask==nil or mask==0),'Invalid ProtoField.framenum options');local f=field('uint32',k,label);f.frameNumber=true;return f end\nProtoField.new=function(label,k,kind,values,display,mask,description) assert(type(kind)=='string' and ProtoField[kind] and kind~='new','unsupported ProtoField type');if kind=='framenum' then return ProtoField.framenum(k,label,display,values,mask) end;if kind=='absolute_time' or kind=='relative_time' then assert(values==nil and (mask==nil or mask==0),'Invalid ProtoField time options');if kind=='absolute_time' then return ProtoField.absolute_time(k,label,display,description) end;assert(display==nil or display==0,'Invalid ProtoField time options');return ProtoField.relative_time(k,label,description) end;assert(values==nil,'ProtoField.new valuestring unsupported in Wasmoon');return field(kind,k,label,mask) end\nexpert={group={CHECKSUM=1,SEQUENCE=2,REASSEMBLE=3,MALFORMED=4,PROTOCOL=5,UNDECODED=6,REQUEST_CODE=7,RESPONSE_CODE=8,SECURITY=9,DEBUG=10},severity={CHAT=1,NOTE=2,WARN=3,ERROR=4}}\nProtoExpert={new=function(k,label,g,s)local f=field('expert',k,label);for name,n in pairs(expert.group) do if n==g then f.group=name end end;for name,n in pairs(expert.severity) do if n==s then f.severity=name end end;return f end}\nPref={};local prefMT={};for _,kind in ipairs({'bool','uint','string','enum'})do Pref[kind]=function(label,default,description)return setmetatable({default=default},prefMT)end end\nfunction Proto(name,label)\n assert(not protos[name],'duplicate Proto '..name)\n local prefs=setmetatable({},{__newindex=function(t,k,v)if getmetatable(v)==prefMT then rawset(t,k,v.default) else rawset(t,k,v) end end})\n local metadata={name=name:upper(),description=label or name}\n local p=setmetatable({fields={},experts={},prefs=prefs},{__index=metadata,__newindex=function(t,k,value)assert(k~='name' and k~='description','Proto metadata is read-only');rawset(t,k,value)end});protos[name]=p;protoNames[p]=name;if __ps_protocol then __ps_protocol(name) end;return p\nend\nlocal createProto=Proto;Proto=setmetatable({new=createProto},{__call=function(_,...)return createProto(...)end})\nlocal function valueOf(v)\n local mt=getmetatable(v);if mt==wideMT or mt==nsMT or mt==addrMT then return tostring(v) elseif mt==baMT then return hex(v.data) end\n if type(v)=='number' and math.type(v)=='integer' and (v>9007199254740991 or v< -9007199254740991) then return tostring(v) end\n assert(type(v)=='number' or type(v)=='boolean' or type(v)=='string','unsupported field value');return v\nend\nlocal function oidText(data,relative)\n assert(#data>0 and #data<=1024,'OID length')\n local arcs,x,continued={},0,false\n for i=1,#data do local b=data:byte(i);assert(continued or b~=128,'Malformed OID arc');assert(x<=(9007199254740991-(b&127))//128,'OID arc overflow');x=x*128+(b&127);continued=b&128~=0;if not continued then arcs[#arcs+1]=x;x=0 end end\n assert(not continued,'Truncated OID arc');if not relative then local first=table.remove(arcs,1);local root=first<40 and 0 or first<80 and 1 or 2;table.insert(arcs,1,first-root*40);table.insert(arcs,1,root)end;return table.concat(arcs,'.')\nend\nlocal function uintBytesRange(r,le)\n assert(#r.data>=1 and #r.data<=4,'UINT_BYTES length prefix width');local n=integer(r.data,le,false,false);assert(n<=2048,'UINT_BYTES length limit');assert(r.at+#r.data+n<=#r.parent,'UINT_BYTES truncated payload');return range(slice(r.parent,r.at+#r.data,n),r.physicalOffset and r.physicalOffset+#r.data or nil,r.source,r.parent,r.at+#r.data)\nend\nlocal function fieldSpan(f,r,le)if f.kind~='uint_bytes' then return r end;local body=uintBytesRange(r,le);return range(r.data..body.data,r.physicalOffset,r.source,r.parent,r.at)end\nlocal function hexPacketRange(r,enc)\n assert((enc&~0x021f0002)==0 and (enc&0x02000000)~=0,'Unsupported hexadecimal encoding');local allowed=enc&0x001f0000;assert(allowed~=0,'Missing hexadecimal separator encoding');assert(#r.data<=4096,'Hexadecimal input limit')\n local separators={[':']=0x20000,['-']=0x40000,['.']=0x80000,[' ']=0x100000};local out,i={},1\n while i<=#r.data do local pair=r.data:sub(i,i+1);if not pair:match('^%x%x$')then return nil end;out[#out+1]=string.char(tonumber(pair,16));i=i+2;if i>#r.data then break end;local sep=separators[r.data:sub(i,i)];if sep then if allowed&sep==0 then return nil end;i=i+1;if i>#r.data then return nil end elseif allowed&0x10000==0 then return nil end end\n return ba(table.concat(out))\nend\nlocal function extract(f,r,le)\n local k=f.kind;if f.frameNumber then assert(#r.data==4,'ProtoField width mismatch')end;local pre=le and 'le_' or '';local v\n if k=='ipv4' and le then return r:le_ipv4()end\n if k=='string' or k=='stringz' or k=='ipv4' or k=='ipv6' or k=='ether' then return r[k](r) end\n if k=='bytes' then return r:bytes() end\n if k=='uint_bytes' then return uintBytesRange(r,le):bytes() end\n if k=='oid' or k=='rel_oid' then return oidText(r.data,k=='rel_oid') end\n if k=='eui64' then assert(#r.data==8,'EUI64 width');local raw=le and r.data:reverse() or r.data;return (raw:gsub('.',function(c)return string.format('%02x:',c:byte())end)):sub(1,-2) end\n if k=='absolute_time' or k=='relative_time' then return wireTime(r,le)end\n if k=='guid' then\n  assert(#r.data==16,'GUID width');local a,b,c=string.unpack((le and '<' or '>')..'I4I2I2',r.data);local tail=hex(r.data:sub(9));return string.format('%08x-%04x-%04x-%s-%s',a,b,c,tail:sub(1,4),tail:sub(5))\n end\n if k=='float' or k=='double' then return r[pre..'float'](r)end\n if k=='expert' then return true end\n if k=='uint64' or k=='int64' then\n  assert(#r.data==8,'ProtoField width mismatch');local w=r[pre..k](r)\n  if f.mask and f.mask~=0 then local m=f.mask;local x=w._bits&m;while m&1==0 do m=m>>1;x=x>>1 end;if k=='int64' then local bits=0;while m~=0 do bits=bits+1;m=m>>1 end;if bits<64 and x&(1<<(bits-1))~=0 then x=x-(1<<bits)end end;return wide(x,k=='uint64')end\n  return w\n end\n if k=='bool' or k:sub(1,4)=='uint' or (f.mask and f.mask~=0) then v=r[pre..'uint'](r) else v=r[pre..'int'](r)end\n if f.mask and f.mask~=0 then local m=f.mask;v=v&m;while m&1==0 do m=m>>1;v=v>>1 end;if k:sub(1,3)=='int' then local bits=0;while m>0 do bits=bits+1;m=m>>1 end;if v&(1<<(bits-1))~=0 then v=v-(1<<bits)end end end\n if k=='bool' then return v~=0 end;return v\nend\nlocal treeMT={};treeMT.__index=treeMT\nlocal function tree(result,presence,details,depth,source,item,experts,repeated)\n return setmetatable({result=result,presence=presence,details=details,depth=depth or -1,source=source,item=item,experts=experts,repeated=repeated},treeMT)\nend\nlocal function treeChild(t,text,r,key,value)\n if not t.details then return t end\n assert(#t.details<1024,'Tree detail item limit');text=tostring(text or '');assert(#text<=4096,'Tree text limit')\n local off,len=-1,0\n if type(r)=='table' and t.source and r.source==t.source and (getmetatable(r)==rangeMT or getmetatable(r)==tvbMT) then off=r.physicalOffset;len=#r.data end\n local item={text=text,depth=t.depth+1,off=off,len=len,key=key,value=value}\n t.details[#t.details+1]=item;return tree(t.result,t.presence,t.details,item.depth,t.source,item,t.experts,t.repeated)\nend\nlocal function writeField(t,key,v)\n if not t.repeated then t.result[key]=v;return end\n t.repeated.writes=t.repeated.writes+1;assert(t.repeated.writes<=4096,'PDU output limit: 4096 values');local old=t.result[key];if old==nil then t.result[key]=v elseif type(old)=='table' then old[#old+1]=v else t.result[key]={old,v} end\nend\nlocal function add(t,f,r,v,le)\n if getmetatable(f)==fieldMT then\n  if v==nil then if getmetatable(r)==rangeMT then v=extract(f,r,le);if f.kind=='uint_bytes' then r=fieldSpan(f,r,le)end else v=r end end\n  if f.kind=='absolute_time' or f.kind=='relative_time' then assert(isNS(v),'NSTime field requires NSTime value')end\n  if f.kind=='ipv4' or f.kind=='ipv6' or f.kind=='ether' then\n   if not isAddr(v) then v=f.kind=='ipv4' and Address.ip(v) or f.kind=='ipv6' and Address.ipv6(v) or Address.ether(v) end\n   assert(v._kind==f.kind,'Address field type mismatch')\n  elseif isAddr(v) then assert(f.kind=='string' or f.kind=='stringz','Address requires address or string field')end\n  if isWide(v) then assert(f.kind=='uint64' or f.kind=='int64' or f.kind=='string' or f.kind=='stringz','64-bit object requires wide or string field');if f.kind=='uint64' or f.kind=='int64' then v=wide(v._bits,f.kind=='uint64')end end\n  if getmetatable(v)==baMT and (f.kind=='oid' or f.kind=='rel_oid')then v=oidText(v.data,f.kind=='rel_oid')end;v=valueOf(v);writeField(t,f.key,v);return treeChild(t,f.label,r,f.key,v)\n elseif protoNames[f] then\n  if t.presence then t.presence[protoNames[f]]=true end\n  local child=treeChild(t, type(r)=='string' and r or v or f.description or protoNames[f],r);if child~=t and child.item then child.item.protocolRoot=true end;return child\n elseif getmetatable(f)==rangeMT or getmetatable(f)==tvbMT then return treeChild(t,r or '',f)\n elseif type(f)=='string' then return treeChild(t,f)\n end\n return tree(t.result,t.presence,t.details,t.depth,t.source,nil,t.experts,t.repeated)\nend\nfunction treeMT:add(f,r,v)return add(self,f,r,v,false)end\nfunction treeMT:add_le(f,r,v)return add(self,f,r,v,true)end\nfunction treeMT:add_packet_field(f,r,enc,...)\n assert(getmetatable(f)==fieldMT and f.kind~='expert' and getmetatable(r)==rangeMT,'Invalid add_packet_field');assert(math.type(enc)=='integer' and enc>=0 and enc<=0xffffffff,'Unsupported add_packet_field encoding')\n local labels={...};for i=1,#labels do labels[i]=tostring(labels[i])end;local label=f.label..(#labels>0 and ' '..table.concat(labels,' ') or '');assert(#label<=4096,'Tree text limit')\n local v,display,span\n if enc&0x02000000~=0 then\n  assert(f.kind=='bytes','Hexadecimal encoding requires bytes field');v=hexPacketRange(r,enc);if not v then return treeChild(self,label..' (invalid hexadecimal bytes)',r),nil,nil end;display=v;span=r\n else\n  assert(enc==0 or enc==0x80000000,'Unsupported add_packet_field encoding');local le=enc==0x80000000\n  local widths={uint8=1,int8=1,uint16=2,int16=2,uint24=3,int24=3,uint32=4,int32=4,uint64=8,int64=8,float=4,double=8,ipv4=4,ipv6=16,ether=6,guid=16,eui64=8};assert(not widths[f.kind] or #r.data==widths[f.kind],'ProtoField width mismatch')\n  span=fieldSpan(f,r,le);if f.kind=='stringz' then local z=r.data:find('%z');assert(z,'Unterminated stringz');span=range(r.data:sub(1,z),r.physicalOffset,r.source,r.parent,r.at)end\n  display=extract(f,f.kind=='stringz' and span or r,le)\n  if f.kind=='uint_bytes' then v=uintBytesRange(r,le):bytes() elseif f.kind=='bytes' or f.kind=='oid' or f.kind=='rel_oid' then v=r:bytes() else v=display end\n end\n local stored=valueOf(display);writeField(self,f.key,stored);return treeChild(self,label,span,f.key,stored),v,span.at+#span.data\nend\nfunction treeMT:add_proto_expert_info(f,msg)\n assert(getmetatable(f)==fieldMT and f.kind=='expert','ProtoExpert expected');self.result[f.key]=msg or true\n if self.experts and #self.experts<16 then local message=tostring(msg or f.label);local duplicate=false;for _,e in ipairs(self.experts) do if e.key==f.key and e.message==message and e.group==(f.group or '') and e.severity==(f.severity or '') then duplicate=true;break end end;if not duplicate then self.experts[#self.experts+1]={key=f.key,message=message,group=f.group or '',severity=f.severity or ''} end end\n if self.details then local n=treeChild(self,msg or f.label,nil,f.key,msg or true);if n.item then n.item.expert={group=f.group,severity=f.severity} end end;return self\nend\nlocal function textEdit(t,v,mode)\n if t.item then v=tostring(v);local text=mode=='append' and (t.item.text..v) or mode=='prepend' and (v..t.item.text) or v;assert(#text<=4096,'Tree text limit');t.item.text=text end\n return t\nend\nfunction treeMT:set_text(v)return textEdit(self,v,'set')end\nfunction treeMT:append_text(v)return textEdit(self,v,'append')end\nfunction treeMT:prepend_text(v)return textEdit(self,v,'prepend')end\nfunction treeMT:set_generated(v)if self.item then self.item.generated=v==nil or v end;return self end\nfunction treeMT:set_hidden(v)if self.item then self.item.hidden=v==nil or v end;return self end\nlocal colMT={};colMT.__index=colMT\nfunction colMT:set(v) self.result[self.key]=tostring(v) end\nfunction colMT:append(v) self:set((self.result[self.key] or '')..tostring(v))end\nfunction colMT:prepend(v) self:set(tostring(v)..(self.result[self.key] or ''))end\nfunction colMT:clear()self:set('')end\ncolMT.__tostring=function(c)return c.result[c.key] or '' end\nlocal function columns(result) return setmetatable({},{__index=function(_,k)if k=='protocol' or k=='info' then return setmetatable({result=result,key=k},colMT)end end,__newindex=function(_,k,v)if k=='protocol' or k=='info' then result[k]=tostring(v)end end}) end\nfunction register_field(name,description)__field(name,description or name)end\nfunction register_dissector(proto,port,fn)\n assert(callbacks[proto] and type(fn)=='function' and math.type(port)=='integer' and port>=0 and port<=65535,'invalid dissector')\n local a=callbacks[proto][port] or {};a[#a+1]=fn;callbacks[proto][port]=a;__port(proto,port)\nend\nfunction dissect_tcp_pdus(buf,root,minHeader,getLen,decodePdu)\n local i=activeInfo;assert(i and i.can_desegment>0,'dissect_tcp_pdus requires TCP desegment route');assert(math.type(minHeader)=='integer' and minHeader>0 and minHeader<=65536 and type(getLen)=='function' and type(decodePdu)=='function','Invalid dissect_tcp_pdus arguments')\n local pos,n,count=0,buf:len(),0\n while pos<n do\n  count=count+1;assert(count<=20000,'PDU count limit');local remain=n-pos\n  if remain<minHeader then i.desegment_offset=pos;i.desegment_len=DESEGMENT_ONE_MORE_SEGMENT;return end\n  local size=getLen(buf,i,pos);assert(math.type(size)=='integer','Invalid PDU length')\n  if size==0 then i.desegment_offset=pos;i.desegment_len=DESEGMENT_ONE_MORE_SEGMENT;return end\n  if size<minHeader or size>32*1024*1024 then i.__ps_rejected=true;return end\n  if size>remain then i.desegment_offset=pos;i.desegment_len=size-remain;return end\n  local used=decodePdu(buf(pos,size):tvb(),i,root);if used==0 then i.__ps_rejected=true;return end\n  pos=pos+size\n end\nend\nlocal function callProto(p,b,i,t)\n assert(type(p.dissector)=='function','missing dissector')\n if not __ps_protocol then return p.dissector(b,i,t) end\n local beforeProtocol,beforeInfo=t.result.protocol,t.result.info\n local scope=tree({},{},t.details and {} or nil,t.depth,t.source,nil,t.experts and {} or nil,t.repeated and {writes=0} or nil);local beforeComments=#(i.__ps_comments or {});local savedInfo=activeInfo;activeInfo=i;local consumed=p.dissector(b,i,scope);activeInfo=savedInfo;if i.__ps_rejected then consumed=0 end\n if consumed~=0 then\n  local accepted=next(scope.presence) or next(scope.result) or t.result.protocol~=beforeProtocol or t.result.info~=beforeInfo or type(consumed)=='number' and consumed>0\n  for k,v in pairs(scope.result) do if t.repeated and type(v)=='table' then for _,x in ipairs(v)do writeField(t,k,x)end elseif t.repeated and k~='protocol' and k~='info' then writeField(t,k,v)else t.result[k]=v end end\n  if t.experts then for _,e in ipairs(scope.experts) do if #t.experts>=16 then break end;t.experts[#t.experts+1]=e end end\n  if t.details then for _,item in ipairs(scope.details) do assert(#t.details<1024,'Tree detail item limit');t.details[#t.details+1]=item end end\n  if accepted then\n   scope.presence[protoNames[p]]=true\n   for name in pairs(scope.presence) do if name~='info' and name~='protocol' and t.result[name]==nil then t.result[name]=true end end\n  end\n else\n  t.result.protocol,t.result.info=beforeProtocol,beforeInfo; if i.__ps_comments then for j=#i.__ps_comments,beforeComments+1,-1 do i.__ps_comments[j]=nil end end\n end\n return consumed\nend\nlocal function handle(p)return {call=function(_,b,i,t)return callProto(p,b,i,t)end}end\nDissector={get=function(name)local p=protos[name];assert(p,'unknown Lua dissector: '..tostring(name));return handle(p)end}\nlocal getup=debug and debug.getupvalue\nlocal dump=string.dump\nlocal function detectsFraming(p)\n if p.packetscope_desegment~=nil then assert(type(p.packetscope_desegment)=='boolean','Invalid packetscope_desegment');return p.packetscope_desegment end\n local seen,remaining,entries={},128,2048\n local function scan(x,depth)\n  if remaining<=0 or depth>8 or seen[x] then return false end;seen[x]=true;remaining=remaining-1\n  if type(x)=='function' then\n   local ok,b=pcall(dump,x,true);if ok and (#b<=262144) and (b:find('desegment_len',1,true) or b:find('desegment_offset',1,true) or b:find('dissect_tcp_pdus',1,true)) then return true end\n   if getup then for j=1,64 do local name,value=getup(x,j);if not name then break end;if name~='_ENV' and (type(value)=='function' or type(value)=='table') and scan(value,depth+1) then return true end end end\n  elseif type(x)=='table' then for _,v in next,x do entries=entries-1;if remaining<=0 or entries<0 then break end;if (type(v)=='function' or type(v)=='table') and scan(v,depth+1) then return true end end end\n  return false\n end\n return scan(p.dissector,0)\nend\nlocal tableMT={};tableMT.__index=tableMT\nfunction tableMT:add(key,p)\n assert(type(p)=='table' and type(p.dissector)=='function','Lua Proto expected');assert(math.type(key)=='integer','integer selector required');self.entries[key]=p\n if self.transport=='tcp' then local framed=detectsFraming(p);framedTcp[key]=framed and protoNames[p] or nil;if __ps_tcp_framing then __ps_tcp_framing(key,framed and protoNames[p] or '')end end\n if self.transport and not self.registered[key] then self.registered[key]=true;register_dissector(self.transport,key,function(bytes,sp,dp,i,t)local selected=self.entries[key];if selected then i.__ps_consumed=callProto(selected,tvb(bytes,t.source and 0 or nil,t.source),i,t)end end)end\nend\nfunction tableMT:get_dissector(key)local p=self.entries[key];return p and handle(p) or nil end\nfunction tableMT:try(key,b,i,t)local p=self.entries[key];if not p then return 0 end;return callProto(p,b,i,t) or b:len()end\nlocal function newTable(name,transport)local t=setmetatable({entries={},registered={},transport=transport},tableMT);tables[name]=t;return t end\nnewTable('udp.port','udp');newTable('tcp.port','tcp')\nDissectorTable={get=function(name)assert(tables[name],'unsupported dissector table '..tostring(name));return tables[name]end,new=function(name)assert(not tables[name],'duplicate dissector table');return newTable(name)end}\nfunction __dispatch(proto,sp,dp,h,number,src,dst,ts,stage,detail,dlSrc,dlDst,probe,reconstructed)\n local port=callbacks[proto] and (callbacks[proto][dp] and dp or sp); local a=port and callbacks[proto][port];if not a then return {} end\n local framed=proto=='tcp' and framedTcp[port]~=nil;if framed and stage~='pdu' then return {} end\n local bytes=unhex(h);local result={};local sourceAddr,destAddr=inputAddr(src),inputAddr(dst);local i={number=number,src=sourceAddr,dst=destAddr,net_src=sourceAddr,net_dst=destAddr,dl_src=inputAddr(dlSrc,'ether'),dl_dst=inputAddr(dlDst,'ether'),src_port=sp,dst_port=dp,abs_ts=ts,visited=false,packetscope_stage=stage or 'packet',cols=columns(result),private={},can_desegment=framed and 2 or 0,saved_can_desegment=framed and 2 or 0,desegment_len=0,desegment_offset=0};activeInfo=nil;local comments={};i.__ps_comments=comments;local collectEvents=not probe and (stage==nil or stage=='packet' or reconstructed==true and (stage=='pdu' or stage=='message' or stage=='datagram'))\n function i:add_packet_comment(v)\n  if not collectEvents then return end\n  assert(type(v)=='string','Packet comment must be a string');assert(#v<=2048,'Packet comment length limit')\n  if not v:match('%S') then return end\n  for _,c in ipairs(comments) do if c==v then return end end\n  assert(#comments<8 and #table.concat(comments,'\\n')+#v+1<=4096,'Packet comment limit');comments[#comments+1]=v\n end\n local details=(detail or probe) and {} or nil;local t=tree(result,nil,details,-1,details and {} or nil,nil,collectEvents and {} or nil,framed and {writes=0} or nil)\n for _,fn in ipairs(a)do for k,v in pairs(fn(bytes,sp,dp,i,t) or {})do result[k]=valueOf(v)end end\n if framed then local consumed=i.__ps_consumed;if consumed==nil then consumed=#bytes end;if probe then if __ps_desegment_request then __ps_desegment_request(i.desegment_len,i.desegment_offset,consumed)end;result={} elseif i.desegment_len~=0 or consumed~=#bytes then error('Incomplete or rejected final TCP PDU',0)end end\n if t.experts and __ps_expert then for _,e in ipairs(t.experts) do __ps_expert(e.key,e.message,e.group,e.severity) end end\n if #comments>0 then result['frame.plugin_comment.lua']=table.concat(comments,'\\n') end\n if details and __ps_tree_item then for _,x in ipairs(details)do __ps_tree_item(x.text,x.depth,x.off,x.len,x.key or '',x.value,x.generated==true,x.hidden==true,x.expert and x.expert.group or '',x.expert and x.expert.severity or '',x.protocolRoot==true)end end\n return result\nend\n\n-- Wasmoon injects these hooks. Native Lua test harnesses without hooks keep their native print.\nif __ps_print_enabled~=nil then\n local enabled,drop,write=__ps_print_enabled,__ps_print_drop,__ps_print\n function print(...)\n  if not enabled() then drop();return end\n  local parts,total={},0\n  for i=1,math.min(select('#',...),100) do\n   local value=tostring(select(i,...))\n   local part=value:sub(1,math.max(0,2048-total))\n   parts[#parts+1]=part;total=total+#part+1\n   if total>=2048 then break end\n  end\n  write(table.concat(parts,'\\t'))\n end\nend\n"
      );
      stage = "Wasmoon plugin initialization";
      const project = m.debugEntries ?? m.projectEntries,
        fileMap = project
          ? await wasmoonLoadProject(
              lua,
              project,
              printContext,
              activeFiles,
              loadedModules,
              dependencies
            )
          : null;
      if (m.debugEntries) {
        lua.global.set("__ps_debug_files", fileMap);
        lua.global.set("__ps_trace_cut", () => (traceCut = true));
        lua.global.set("__ps_trace_point", (stack) => {
          if (tracePoints.length >= 1024) {
            traceCut = true;
            return;
          }
          const frames = Array.isArray(stack) ? stack : Object.values(stack || {});
          if (!frames.length) {
            return;
          }
          for (const f of frames) {
            if (!Array.isArray(f.vars)) {
              f.vars = Object.values(f.vars || {});
            }
          }
          tracePoints.push({
            ...frames[0],
            depth: frames.length,
            stack: frames,
          });
        });
        await lua.doString(
          "\nlocal dbg=debug\nlocal getinfo,getlocal,getupvalue,sethook=dbg.getinfo,dbg.getlocal,dbg.getupvalue,dbg.sethook\nlocal function repr(v)\n local t=type(v)\n if t=='string' then return t, string.format('%q',string.sub(v,1,160))\n elseif t=='number' or t=='boolean' or t=='nil' then return t,tostring(v)\n elseif t=='table' then\n  local mt=getmetatable(v)\n  if type(mt)=='table' and rawget(mt,'__ps_wide64')==true then local b,u=rawget(v,'_bits'),rawget(v,'_unsigned');return u and 'UInt64' or 'Int64',u and string.format('%u',b) or tostring(b) end\n  if type(mt)=='table' and rawget(mt,'__ps_address')==true then local t=rawget(v,'_text');return 'Address',t~='' and t or '(unset)' end\n  if type(mt)=='table' and rawget(mt,'__ps_nstime')==true then local s,n=rawget(v,'_secs'),rawget(v,'_nsecs');if type(s)=='number' and type(n)=='number' then return 'NSTime',(s<0 or n<0 and s==0) and string.format('-%d.%09d',math.abs(s),math.abs(n)) or string.format('%d.%09d',s,n) end end\n  local data=rawget(v,'data')\n  if type(data)=='string' then return 'Buffer','length='..#data..' \u00b7 '..(string.sub(data,1,24):gsub('.',function(c)return string.format('%02x ',c:byte())end)) end\n end\n return t,'['..t..']'\nend\nfunction __ps_trace_dispatch(...)\n local ticks,points,variables=0,0,0\n local payloadLen=#select(4,...)/2\n local function watch(v)\n  if type(v)~='table' then return nil end\n  local data,off=rawget(v,'data'),rawget(v,'physicalOffset')\n  if rawget(v,'source') and type(data)=='string' and math.type(off)=='integer' and off>=0 and off+#data<=payloadLen then return {buffer=0,off=off,len=#data} end\n end\n local function hook(event,line)\n  if event=='count' then ticks=ticks+1000;if ticks>1000000 then error('Wasmoon debug instruction limit',0) end;return end\n  local info=getinfo(2,'Slnf')\n  if not info or not __ps_debug_files[info.source] then return end\n  if points>=1024 or variables>=24000 then __ps_trace_cut();return end\n  points=points+1\n  local frames={}\n  for level=2,40 do\n   local f=getinfo(level,'Slnf')\n   if not f then break end\n   if __ps_debug_files[f.source] then\n    local vars,seen={},{}\n    for j=1,48 do\n     local name,v=getlocal(level,j);if not name then break end\n     if name:sub(1,1)~='(' and not seen[name] then local t,val=repr(v);vars[#vars+1]={name=name,type=t,value=val,scope='Local',memory=watch(v)};seen[name]=true end\n    end\n    for j=1,48 do\n     if #vars>=48 then break end\n     local name,v=getupvalue(f.func,j);if not name then break end\n     if name~='_ENV' and not seen[name] then local t,val=repr(v);vars[#vars+1]={name=name,type=t,value=val,scope='Upvalue',memory=watch(v)};seen[name]=true end\n    end\n    variables=variables+#vars\n    frames[#frames+1]={file=__ps_debug_files[f.source],line=f.currentline,name=f.name or '<function>',vars=vars}\n    if #frames>=16 then break end\n   end\n  end\n  if #frames>0 then __ps_trace_point(frames) end\n end\n sethook(hook,'l',1000)\n local ok,result=pcall(__dispatch,...)\n sethook()\n if not ok then error(result,0) end\n return result\nend\n"
        );
        handler = lua.global.get("__ps_trace_dispatch");
      } else {
        if (!project) {
          await lua.doString(m.code);
        }
        handler = lua.global.get("__dispatch");
      }
      extractorLoading = false;
      self.postMessage({
        id: m.id,
        fields,
        protocols,
        ports,
        tcpFraming: [...tcpFraming].map(([port, protocol]) => ({
          port,
          protocol,
        })),
        extractors: [...extractors],
        activeFiles: [...activeFiles],
        loadedModules: [...loadedModules],
        dependencies: [...dependencies].map(([file, names]) => ({
          name: file,
          requires: [...names],
        })),
        prints: printLines,
        printDropped,
      });
    } else if (m.kind === "batch") {
      tracePoints = [];
      traceCut = false;
      const result = [];
      for (const p of m.packets) {
        fieldInputs = !p.stage || p.stage === "packet" ? (p.nativeFields ?? {}) : {};
        fieldValuesCache = extractors.size ? new Map() : null;
        detailItems = p.detail || p.probe ? [] : null;
        expertItems = [];
        probeInfo = null;
        detailBytes = p.detail || p.probe ? Math.floor(p.hex.length / 2) : 0;
        printContext = {
          stage: p.probe
            ? "probe " + (p.stage || "pdu")
            : p.detail
              ? "selected " + (p.stage || "packet")
              : p.stage || "packet",
          frame: p.id,
        };
        try {
          let r =
            p.detail || p.probe
              ? handler(
                  p.proto,
                  p.sp,
                  p.dp,
                  p.hex,
                  p.id,
                  p.src || "",
                  p.dst || "",
                  p.ts ?? 0,
                  p.stage || "packet",
                  true,
                  p.dlSrc || "",
                  p.dlDst || "",
                  p.probe === true,
                  p.reconstructed === true
                )
              : handler(
                  p.proto,
                  p.sp,
                  p.dp,
                  p.hex,
                  p.id,
                  p.src || "",
                  p.dst || "",
                  p.ts ?? 0,
                  p.stage || "packet",
                  false,
                  p.dlSrc || "",
                  p.dlDst || "",
                  false,
                  p.reconstructed === true
                );
          if (p.probe) {
            result.push({
              id: p.id,
              values: {},
              probe: probeInfo
                ? {
                    ...probeInfo,
                    roots: detailItems.filter((x) => x.depth === 0 && x.protocolRoot && !x.hidden),
                  }
                : { error: "No native TCP request metadata" },
            });
            continue;
          }
          const safe = {};
          for (const [k, v] of Object.entries(r || {})) {
            if (
              (Object.prototype.hasOwnProperty.call(fields, k) ||
                Object.prototype.hasOwnProperty.call(protocols, k)) &&
              (typeof v === "string" || typeof v === "number" || typeof v === "boolean")
            ) {
              safe[k] = v;
            } else if (
              p.stage === "pdu" &&
              tcpFraming.has(ports.tcp?.includes(p.dp) ? p.dp : p.sp) &&
              Object.prototype.hasOwnProperty.call(fields, k) &&
              Array.isArray(v) &&
              v.length <= 4096 &&
              v.every(
                (x) =>
                  typeof x === "string" ||
                  typeof x === "boolean" ||
                  (typeof x === "number" && Number.isFinite(x))
              )
            ) {
              safe[k] = v;
            } else if ((k === "protocol" || k === "info") && typeof v === "string") {
              safe[k] = v;
            } else if (
              k === "frame.plugin_comment.lua" &&
              typeof v === "string" &&
              v.length <= 4096
            ) {
              safe[k] = v;
            }
          }
          result.push({
            id: p.id,
            values: safe,
            ...(expertItems.length ? { experts: expertItems } : {}),
            ...(p.detail ? { details: detailItems } : {}),
          });
        } catch (e) {
          result.push({ id: p.id, error: String(e) });
        } finally {
          detailItems = null;
          expertItems = null;
          probeInfo = null;
          fieldInputs = null;
          fieldValuesCache = null;
        }
      }
      self.postMessage({
        id: m.id,
        result,
        prints: printLines,
        printDropped,
        ...(m.trace ? { tracePoints, traceCut } : {}),
      });
    }
  } catch (e) {
    self.postMessage({
      id: m.id,
      error: stage + ": " + String(e),
      prints: printLines,
      printDropped,
    });
  }
};
