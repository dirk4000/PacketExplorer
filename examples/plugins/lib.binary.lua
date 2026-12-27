-- A local module: no filesystem access, loaded once by the compiler.
local binary={}
function binary.seq(buf)
    return buf(2,2):uint()
end
return binary
