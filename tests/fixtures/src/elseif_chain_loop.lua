local values = { ... }
local total = 0

for i = 1, #values do
    local v = values[i]

    if type(v) == "number" then
        total = total + v
    elseif v == nil then
        total = total + 0
    elseif v == false then
        total = total - 2
    else
        total = total + tostring(v):len()
    end
end

return total
