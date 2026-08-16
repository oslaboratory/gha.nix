{
  description = "gha-nix-cache: Nix-native caching for GitHub Actions";

  inputs = {
    crane = {
      url = "github:ipetkov/crane";
    };

    flake-parts.url = "github:hercules-ci/flake-parts";

    git-hooks = {
      url = "github:cachix/git-hooks.nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    # Fabric Packages replaces nixpkgs in place: ordinary nixpkgs usage keeps
    # working while every package carries the supply-chain decision surface.
    nixpkgs.url = "github:oslaboratory/pkgs";

    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    treefmt-nix = {
      url = "github:numtide/treefmt-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = inputs: import ./nix/lib/mk-flake.nix { inherit inputs; };
}
