{
  actionCommits,
  callPackage,
  jq,
  runCommand,
  testers,
  writeTextDir,
}:
let
  extract = workflowSources: callPackage ./actions.nix { inherit workflowSources; };
  refused =
    path: text:
    testers.testBuildFailure' {
      drv = extract (writeTextDir path text);
      expectedBuilderExitCode = 5;
      expectedBuilderLogEntries = [ "external workflow actions must use a full Git commit" ];
    };
  localActions = extract (
    writeTextDir "action.yml" ''
      runs:
        using: composite
        steps:
          - uses: ./actions/relative
          - uses: $/actions/sibling
          - uses: outside/tool/subdir@0123456789ABCDEF0123456789ABCDEF01234567
    ''
  );
in
runCommand "workflow-inputs-test"
  {
    nativeBuildInputs = [ jq ];
    reusableWorkflow = refused ".github/workflows/reusable.yaml" ''
      jobs:
        reuse:
          uses: outside/tool/.github/workflows/ci.yml@main
    '';
    composite = refused "actions/composite/action.yml" ''
      runs:
        using: composite
        steps:
          - uses: outside/tool@0123456789abcdef0123456789abcdef0123456
    '';
  }
  ''
    jq -e 'any(.[]; .file | startswith(".github/workflows/")) and any(.[]; .file == "action.yml")' \
      ${actionCommits} >/dev/null
    jq -e 'length == 1 and .[0].name == "outside/tool" and .[0].commit == "0123456789abcdef0123456789abcdef01234567"' \
      ${localActions} >/dev/null

    filter=${../jq/buildable.jq}
    check='{"attrPath":["checks","x86_64-linux","test"],"drvPath":"/nix/store/example.drv"}'
    pkg='{"attrPath":["packages","x86_64-linux","gha-nix-cache"],"drvPath":"/nix/store/pkg.drv"}'
    shell='{"attrPath":["devShells","x86_64-linux","default"],"drvPath":"/nix/store/shell.drv"}'
    installables=$(jq -sr --arg system x86_64-linux -f "$filter" <<< "$check"$'\n'"$pkg"$'\n'"$shell")
    [ "$installables" = '/nix/store/example.drv^*' ]

    if jq -sr --arg system x86_64-linux -f "$filter" > partial <<EOF
    $check
    {"attr":"checks.x86_64-linux.clippy","error":"evaluation failed"}
    EOF
    then
      echo "accepted a failed check evaluation" >&2
      exit 1
    fi
    [ ! -s partial ]

    cache_filter=${../jq/cacheable.jq}
    selection=$(jq -s --arg system x86_64-linux --arg offered "kvm" -f "$cache_filter" <<< "$check"$'\n'"$pkg"$'\n'"$shell")
    jq -e '.outputs == ["/nix/store/example.drv", "/nix/store/pkg.drv"] and .input_roots == ["/nix/store/example.drv", "/nix/store/pkg.drv", "/nix/store/shell.drv"]' <<< "$selection" >/dev/null

    drv_filter=${../jq/input-drvs.jq}
    inputs=$(jq -r -f "$drv_filter" <<< '{"/nix/store/pkg.drv":{"inputDrvs":{"/nix/store/dep.drv":{"outputs":["out","dev"]}}}}')
    [ "$inputs" = $'/nix/store/dep.drv^out\n/nix/store/dep.drv^dev' ]
    touch "$out"
  ''
