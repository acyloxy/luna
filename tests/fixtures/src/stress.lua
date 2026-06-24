-- Lua 5.1 / LuaJIT 2.1 compatible decompiler stress test

local _VERSION_INFO = {
    lua = _VERSION,
    luajit = jit and jit.version or false
}

local unpack = unpack or table.unpack

local function printf(fmt, ...)
    io.write(string.format(fmt, ...))
end

-- Optional LuaJIT bit module
local has_bit, bit = pcall(require, "bit")

local GLOBAL_STATE = {
    count = 0,
    flags = {},
    cache = setmetatable({}, { __mode = "kv" })
}

local function make_accumulator(seed)
    local total = seed or 0
    local history = {}

    return function(...)
        local args = { ... }

        for i = 1, #args do
            local v = args[i]

            if type(v) == "number" then
                total = total + v
                history[#history + 1] = v
            elseif type(v) == "table" then
                for k, n in pairs(v) do
                    if type(k) == "number" and type(n) == "number" then
                        total = total + k * n
                    elseif type(k) == "string" and type(n) == "number" then
                        total = total + #k + n
                    else
                        total = total - 1
                    end
                end
            elseif v == nil then
                total = total + 0
            elseif v == false then
                total = total - 2
            else
                total = total + tostring(v):len()
            end
        end

        return total, history
    end
end

local Object = {}
Object.__index = Object

function Object:new(name, value)
    local obj = {
        name = name or "anonymous",
        value = value or 0,
        children = {}
    }

    return setmetatable(obj, self)
end

function Object:add(child)
    self.children[#self.children + 1] = child
    return self
end

function Object:walk(visitor, depth)
    depth = depth or 0

    visitor(self, depth)

    for i = 1, #self.children do
        local child = self.children[i]

        if child and type(child.walk) == "function" then
            child:walk(visitor, depth + 1)
        else
            visitor({
                name = "invalid",
                value = -1,
                children = {}
            }, depth + 1)
        end
    end
end

Object.__tostring = function(self)
    return string.format("<Object name=%s value=%s>", tostring(self.name), tostring(self.value))
end

Object.__add = function(a, b)
    local av = type(a) == "table" and a.value or a
    local bv = type(b) == "table" and b.value or b
    return Object:new("sum", av + bv)
end

Object.__call = function(self, ...)
    local acc = make_accumulator(self.value)
    local result = acc(...)
    self.value = result
    return self
end

local function custom_pairs(t)
    local keys = {}

    for k in pairs(t) do
        keys[#keys + 1] = k
    end

    table.sort(keys, function(a, b)
        return tostring(a) < tostring(b)
    end)

    local i = 0

    return function()
        i = i + 1
        local k = keys[i]

        if k ~= nil then
            return k, t[k]
        end
    end
end

local function recursive_mixed(n, memo)
    memo = memo or {}

    if n < 0 then
        return nil, "negative"
    elseif n == 0 then
        return 0
    elseif n == 1 then
        return 1
    elseif memo[n] then
        return memo[n]
    else
        local a = recursive_mixed(n - 1, memo)
        local b = recursive_mixed(n - 2, memo)

        local r

        if n % 5 == 0 then
            r = a + b + 1
        elseif n % 3 == 0 then
            r = a + b - 1
        else
            r = a + b
        end

        memo[n] = r
        return r
    end
end

local function make_iterator(limit)
    local i = 0
    local state = {
        odd = 0,
        even = 0,
        stop = false
    }

    return function()
        if state.stop then
            return nil
        end

        i = i + 1

        while i <= limit do
            if i % 2 == 0 then
                state.even = state.even + 1

                if i % 6 == 0 then
                    i = i + 1
                else
                    return i, "even", state.even
                end
            else
                state.odd = state.odd + 1

                if i % 5 == 0 then
                    repeat
                        i = i + 1

                        if i > limit then
                            state.stop = true
                            return nil
                        end
                    until i % 2 == 1
                else
                    return i, "odd", state.odd
                end
            end
        end

        state.stop = true
        return nil
    end
end

local function coroutine_worker(data)
    return coroutine.create(function()
        local total = 0

        for i = 1, #data do
            local item = data[i]

            if type(item) == "number" then
                total = total + item
                coroutine.yield("number", i, total)
            elseif type(item) == "string" then
                for c in item:gmatch(".") do
                    local byte = string.byte(c)

                    if byte % 2 == 0 then
                        total = total + byte
                    else
                        total = total - byte
                    end

                    coroutine.yield("char", c, total)
                end
            elseif type(item) == "table" then
                for k, v in pairs(item) do
                    if type(v) == "number" then
                        total = total + v
                    elseif type(v) == "boolean" then
                        total = total + (v and 1 or -1)
                    else
                        total = total + #tostring(k)
                    end

                    coroutine.yield("table", k, total)
                end
            else
                coroutine.yield("unknown", type(item), total)
            end
        end

        return total
    end)
end

local function complex_control_flow(input, ...)
    local varargs = { ... }
    local output = {}
    local accumulator = make_accumulator(10)
    local status = "init"
    local i = 1

    repeat
        local item = input[i]

        if item == nil then
            status = "nil-break"
            break
        end

        if type(item) == "number" then
            if item < 0 then
                local n = -item

                while n > 0 do
                    if n % 2 == 0 then
                        output[#output + 1] = {
                            kind = "negative-even",
                            value = n
                        }
                    else
                        output[#output + 1] = {
                            kind = "negative-odd",
                            value = n
                        }
                    end

                    if n > 10 then
                        n = n - 3
                    elseif n > 5 then
                        n = n - 2
                    else
                        n = n - 1
                    end
                end
            elseif item == 0 then
                local j = 0

                while true do
                    j = j + 1

                    if j == 2 then
                        output[#output + 1] = "zero-middle"
                    elseif j > 4 then
                        break
                    else
                        output[#output + 1] = "zero-loop"
                    end
                end
            else
                for a = 1, item do
                    for b = item, 1, -1 do
                        if a == b then
                            output[#output + 1] = a * b
                        elseif a < b then
                            if (a + b) % 3 == 0 then
                                output[#output + 1] = a + b
                            elseif (a * b) % 4 == 0 then
                                output[#output + 1] = a - b
                            else
                                output[#output + 1] = b - a
                            end
                        else
                            if a % 2 == 0 then
                                break
                            else
                                output[#output + 1] = -a
                            end
                        end
                    end
                end
            end
        elseif type(item) == "string" then
            local len = #item

            if len == 0 then
                output[#output + 1] = "empty"
            else
                for pos = 1, len do
                    local ch = item:sub(pos, pos)

                    if ch:match("%d") then
                        output[#output + 1] = tonumber(ch) * pos
                    elseif ch:match("%a") then
                        if ch == ch:upper() then
                            output[#output + 1] = ch:lower()
                        else
                            output[#output + 1] = ch:upper()
                        end
                    else
                        output[#output + 1] = string.byte(ch)
                    end
                end
            end
        elseif type(item) == "table" then
            local subtotal = 0

            for k, v in custom_pairs(item) do
                if type(k) == "number" then
                    if type(v) == "number" then
                        subtotal = subtotal + k * v
                    elseif type(v) == "string" then
                        subtotal = subtotal + k + #v
                    else
                        subtotal = subtotal - k
                    end
                elseif type(k) == "string" then
                    if type(v) == "table" then
                        for kk, vv in pairs(v) do
                            if kk == "skip" then
                                break
                            elseif type(vv) == "number" then
                                subtotal = subtotal + vv
                            else
                                subtotal = subtotal + #tostring(vv)
                            end
                        end
                    elseif type(v) == "function" then
                        local ok, res = pcall(v, k, subtotal)

                        if ok then
                            subtotal = subtotal + (tonumber(res) or 0)
                        else
                            subtotal = subtotal - #tostring(res)
                        end
                    else
                        subtotal = subtotal + #k + #tostring(v)
                    end
                else
                    subtotal = subtotal + 1
                end
            end

            local acc_result = accumulator(subtotal, item, unpack(varargs))
            output[#output + 1] = acc_result
        elseif type(item) == "function" then
            local ok, result = xpcall(function()
                return item(i, output, accumulator)
            end, function(err)
                return "handled:" .. tostring(err)
            end)

            if ok then
                output[#output + 1] = result
            else
                output[#output + 1] = result
            end
        elseif type(item) == "boolean" then
            output[#output + 1] = item and "true-branch" or "false-branch"
        else
            output[#output + 1] = "unknown:" .. type(item)
        end

        i = i + 1
    until i > #input

    return output, status
end

local function bit_stress(x, y)
    if not has_bit then
        return x + y, "no-bit"
    end

    local r = 0

    for i = 0, 7 do
        local mask = bit.lshift(1, i)

        if bit.band(x, mask) ~= 0 then
            r = bit.bxor(r, bit.lshift(y, i % 3))
        else
            r = bit.bor(r, bit.rshift(y, i % 2))
        end
    end

    return r, "bit"
end

local function metatable_stress()
    local root = Object:new("root", 1)
    local a = Object:new("a", 2)
    local b = Object:new("b", 3)
    local c = Object:new("c", 4)

    root:add(a:add(c)):add(b)

    local sum = a + b + c
    sum("x", 5, { 1, 2, alpha = 3 })

    local visited = {}

    root:walk(function(node, depth)
        visited[#visited + 1] = {
            text = tostring(node),
            depth = depth,
            value = node.value
        }
    end)

    return sum, visited
end

local function environment_stress()
    local env = {
        secret = 42,
        tostring = tostring,
        tonumber = tonumber,
        string = string
    }

    local f = function(x)
        return tostring(secret) .. ":" .. string.reverse(tostring(x))
    end

    setfenv(f, env)

    return f("abc123")
end

local function vararg_stress(...)
    local n = select("#", ...)
    local result = {}

    for i = 1, n do
        local v = select(i, ...)

        if v == nil then
            result[#result + 1] = "nil"
        elseif v == false then
            result[#result + 1] = "false"
        elseif v == true then
            result[#result + 1] = "true"
        else
            result[#result + 1] = tostring(v)
        end
    end

    return table.concat(result, "|"), n
end

local function main()
    local input = {
        3,
        -7,
        0,
        "Ab3!",
        {
            z = 9,
            a = {
                1,
                2,
                skip = true,
                3
            },
            b = function(k, subtotal)
                if subtotal % 2 == 0 then
                    return subtotal / 2
                else
                    error("odd subtotal for " .. tostring(k))
                end
            end,
            [4] = "four",
            [2] = 10
        },
        function(index, output, acc)
            local t = 0

            for i = 1, index do
                if i % 2 == 0 then
                    t = t + i
                else
                    t = t - i
                end
            end

            local r = acc(t, { x = 1, y = 2 })

            if r > 50 then
                return "large:" .. r
            else
                return "small:" .. r
            end
        end,
        true,
        false
    }

    local out, status = complex_control_flow(input, "extra", 99, nil, false)

    printf("Lua: %s\n", tostring(_VERSION_INFO.lua))
    printf("LuaJIT: %s\n", tostring(_VERSION_INFO.luajit))
    printf("Status: %s\n", tostring(status))

    for i, v in ipairs(out) do
        if type(v) == "table" then
            printf("out[%d] = table\n", i)

            for k, vv in pairs(v) do
                printf("  %s => %s\n", tostring(k), tostring(vv))
            end
        else
            printf("out[%d] = %s\n", i, tostring(v))
        end
    end

    for k, tag, count in make_iterator(20) do
        if k > 15 then
            break
        elseif tag == "even" then
            GLOBAL_STATE.flags[k] = count
        else
            GLOBAL_STATE.flags[-k] = count
        end
    end

    local co = coroutine_worker({
        1,
        "Az9",
        {
            alpha = 10,
            beta = false,
            gamma = "text"
        },
        nil,
        true
    })

    while coroutine.status(co) ~= "dead" do
        local ok, kind, key, total = coroutine.resume(co)

        if not ok then
            printf("coroutine error: %s\n", tostring(kind))
            break
        end

        if kind ~= nil then
            printf("yield: kind=%s key=%s total=%s\n",
                tostring(kind),
                tostring(key),
                tostring(total)
            )
        end
    end

    local fibish = recursive_mixed(10)
    printf("recursive_mixed(10) = %s\n", tostring(fibish))

    local br, bm = bit_stress(123, 45)
    printf("bit_stress = %s mode=%s\n", tostring(br), tostring(bm))

    local sum_obj, visited = metatable_stress()
    printf("sum_obj = %s\n", tostring(sum_obj))

    for i = 1, #visited do
        local node = visited[i]
        printf("visited[%d] depth=%d value=%s text=%s\n",
            i,
            node.depth,
            tostring(node.value),
            node.text
        )
    end

    local env_result = environment_stress()
    printf("environment_stress = %s\n", tostring(env_result))

    local vararg_text, vararg_count = vararg_stress(1, nil, false, true, "hello", { x = 1 })
    printf("vararg_stress = %s count=%d\n", vararg_text, vararg_count)

    local dispatch = {
        add = function(a, b)
            return a + b
        end,
        sub = function(a, b)
            return a - b
        end,
        mul = function(a, b)
            return a * b
        end,
        div = function(a, b)
            if b == 0 then
                return nil, "division by zero"
            end

            return a / b
        end
    }

    local ops = {
        { "add", 10, 5 },
        { "sub", 10, 5 },
        { "mul", 10, 5 },
        { "div", 10, 0 },
        { "missing", 1, 2 }
    }

    for i = 1, #ops do
        local op = ops[i]
        local name, a, b = op[1], op[2], op[3]
        local fn = dispatch[name]

        if fn then
            local r, err = fn(a, b)

            if err then
                printf("op[%d] %s error: %s\n", i, name, err)
            else
                printf("op[%d] %s result: %s\n", i, name, tostring(r))
            end
        else
            printf("op[%d] missing operation: %s\n", i, tostring(name))
        end
    end

    return {
        output = out,
        status = status,
        flags = GLOBAL_STATE.flags,
        fibish = fibish,
        bit = br,
        bit_mode = bm,
        env = env_result
    }
end

local ok, result = xpcall(main, function(err)
    return debug.traceback("fatal: " .. tostring(err), 2)
end)

if not ok then
    io.stderr:write(result .. "\n")
else
    printf("main returned table with status=%s\n", tostring(result.status))
end