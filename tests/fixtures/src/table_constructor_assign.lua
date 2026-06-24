local a, b = ...
local t = {}
t[1] = a
t[2] = b
t.name = a
return t[1], t.name
