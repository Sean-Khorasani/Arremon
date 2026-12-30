{
  description = "Arremon — compact C11 web server and reverse proxy for modern protocols";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f (import nixpkgs { inherit system; }));
    in {
      packages = forAllSystems (pkgs: rec {
        arremon = pkgs.callPackage ./packaging/nix { src = self; };
        default = arremon;
      });
      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${pkgs.callPackage ./packaging/nix { src = self; }}/bin/arremon";
        };
      });
    };
}
