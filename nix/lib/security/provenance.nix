# SLSA v1.0 provenance attestation for a package's build closure (sbomnix
# `provenance`). Build metadata (builder id, timestamps, ...) is supplied via
# PROVENANCE_* env vars when richer attestation is needed; see the CI uploader.
{ pkgs, withTools }:
{ pname, package }:
pkgs.runCommand "${pname}-provenance" (withTools { }) ''
  export HOME="$(mktemp -d)"
  mkdir -p "$out"
  provenance ${package.drvPath} --out "$out/provenance.json"
''
