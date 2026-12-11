{
  jq,
  runCommand,
  workflowSources,
  yq-go,
}:
runCommand "workflow-commits.json"
  {
    nativeBuildInputs = [
      jq
      yq-go
    ];
  }
  ''
    set -euo pipefail
    shopt -s globstar dotglob nullglob
    for path in ${workflowSources}/**/*.{yaml,yml}; do
      file="''${path#${workflowSources}/}"
      yq -o=json '[((.jobs[]? | (.uses, .steps[]?.uses)), .runs.steps[]?.uses) | select(. != null) | {"uses": ., "line": line}]' "$path" |
        jq -c --arg file "$file" -f ${../jq/actions.jq}
    done > references
    jq -s 'sort_by(.file, .line)' references > "$out"
  ''
