{
  description = "gha.nix development inputs";

  inputs = {
    treefmt-nix = {
      url = "github:numtide/treefmt-nix";
      inputs.nixpkgs.follows = "";
    };
    git-hooks = {
      url = "github:cachix/git-hooks.nix";
      inputs.nixpkgs.follows = "";
      inputs.flake-compat.follows = "";
    };
  };

  outputs = _: { };
}
