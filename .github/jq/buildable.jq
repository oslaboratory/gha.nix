map(select(.error != null)) as $failures
| map(select(.attrPath[0:2] == ["checks", $system])) as $checks
| if $failures != [] then
    $failures | map("\(.attr) failed to evaluate: \(.error)\n") | join("") | halt_error(1)
  elif ($checks | length) == 0 then
    "no checks for \($system)\n" | halt_error(1)
  elif any($checks[]; (.drvPath | type) != "string") then
    "unexpected evaluation result for checks.\($system)\n" | halt_error(1)
  else
    $checks[] | "\(.drvPath)^*"
  end
