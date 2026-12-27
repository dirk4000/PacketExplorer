-- Module packages use init.lua, imported relative to the project root.
local binary = require("alarming.binary")
local M = {}
function M.seq(buf)
    return binary.seq(buf)
end
return M
