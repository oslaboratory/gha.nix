{ system }:
flake: {
  checks.${system} = flake.outputs.checks.${system};
  packages.${system} = flake.outputs.packages.${system};
  devShells.${system} = flake.outputs.devShells.${system};
  formatter.${system} = flake.outputs.formatter.${system};
}
