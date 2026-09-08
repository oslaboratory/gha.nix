{
  description = "gha-nix-cache: Nix-native caching for GitHub Actions";

  inputs = {
    crane = {
      url = "github:ipetkov/crane";
    };

    flake-parts.url = "github:hercules-ci/flake-parts";
    flake-parts.inputs.nixpkgs-lib.follows = "pkgs";

    git-hooks = {
      url = "github:cachix/git-hooks.nix";
      inputs.nixpkgs.follows = "pkgs";
    };

    # Fabric Packages is the package authority. It owns the upstream nixpkgs
    # pin, preserves the ordinary package/lib surface, and mounts supply-chain
    # evidence on adopted packages.
    pkgs.url = "github:oslaboratory/pkgs";

    rust-overlay = {
      # Pinned past the deprecated `stdenv.is*` predicates in mk-aggregated.nix.
      url = "github:oxalica/rust-overlay/6ae57a71bcb0bebc7a66cc2bd76942c4cf649167";
      inputs.nixpkgs.follows = "pkgs";
    };

    treefmt-nix = {
      # Pinned to Fabric's locked revision: newer versions reintroduced a
      # deprecated `stdenv.isDarwin` in their check derivation.
      url = "github:numtide/treefmt-nix/27b3b12a8e6375f28ebe122f07d230ca5459bbfa";
      inputs.nixpkgs.follows = "pkgs";
    };
  };

  outputs = inputs: import ./nix/lib/mk-flake.nix { inherit inputs; };
}
