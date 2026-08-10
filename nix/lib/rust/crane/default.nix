{ inputs, ... }:

{
  perSystem =
    {
      pkgs,
      rustToolchainFor,
      nightlyToolchainFor,
      ...
    }:
    {
      _module.args = {
        craneLib = (inputs.crane.mkLib pkgs).overrideToolchain rustToolchainFor;
        craneLibNightly = (inputs.crane.mkLib pkgs).overrideToolchain nightlyToolchainFor;
      };
    };
}
