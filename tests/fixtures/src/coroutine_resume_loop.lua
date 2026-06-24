local co = coroutine.create(function()
    coroutine.yield("first", 1, 2)
    return "done"
end)

while coroutine.status(co) ~= "dead" do
    local ok, kind, key, total = coroutine.resume(co)

    if not ok then
        break
    end

    if kind ~= nil then
        print(kind, key, total)
    end
end
