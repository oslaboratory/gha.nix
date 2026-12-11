def missing: (.requiredSystemFeatures // []) - ($offered | split(" "));
def is_output_kind:
  (.attrPath[0:2] == ["checks", $system])
  or (.attrPath[0:2] == ["packages", $system])
  or (.attrPath == ["formatter", $system]);
def is_shell_kind:
  .attrPath[0:2] == ["devShells", $system];

map(select(.error != null)) as $failed
| map(select(is_output_kind and (.drvPath | type) == "string")) as $all_outputs
| map(select(is_shell_kind and (.drvPath | type) == "string")) as $all_shells
| ($all_outputs | map(select(missing == []))) as $outputs
| ($all_shells | map(select(missing == []))) as $shells
| if $failed != [] then
    $failed | map("\(.attr) failed to evaluate: \(.error)\n") | join("") | halt_error(1)
  elif $outputs == [] then
    "no buildable outputs for \($system) to cache\n" | halt_error(1)
  else
    {
      outputs: ($outputs | map(.drvPath) | unique),
      input_roots: (($outputs + $shells) | map(.drvPath) | unique)
    }
  end
