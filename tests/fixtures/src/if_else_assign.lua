local flag, value = ...
if flag then
  value = value + 1
else
  value = value - 1
end
return value
