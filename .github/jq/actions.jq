.[]
| if (.uses | type) != "string" then
    error("\($file):\(.line): workflow action uses must be a string")
  elif (.uses | startswith("./")) or (.uses | startswith("$/")) then
    empty
  else
    . as $reference
    | (.uses | capture("\\A(?<name>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:/[A-Za-z0-9_./-]+)?@(?<commit>[0-9a-fA-F]{40})\\z")
        // error("\($file):\($reference.line): external workflow actions must use a full Git commit: \($reference.uses)")) as $action
    | {file: $file, line: $reference.line, name: $action.name, commit: ($action.commit | ascii_downcase)}
  end
