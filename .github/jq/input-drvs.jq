(.derivations // .)
| to_entries[]
| .value
| (.inputs.drvs // .inputDrvs // {})
| to_entries[]
| .key as $drv
| (if ($drv | startswith("/nix/store/")) then $drv else "/nix/store/" + $drv end) as $path
| (if (.value | type) == "object" then (.value.outputs // []) else .value end)[]
| "\($path)^\(.)"
