{
  perSystem =
    { craneLib, commonArgs, ... }:
    {
      _module.args.cargoArtifacts = craneLib.buildDepsOnly commonArgs;
    };
}
