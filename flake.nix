{
  outputs = inputs @ {flake-parts, ...}:
    flake-parts.lib.mkFlake {inherit inputs;} ({
      flake-parts-lib,
      self,
      lib,
      withSystem,
      ...
    }: {
      imports =
        [
          ./nixos/tests/flake-part.nix
        ]
        ++ lib.optional (inputs.devshell ? flakeModule) {
          imports = [inputs.devshell.flakeModule];

          perSystem = {pkgs, ...}: {
            devshells.default = {
              packages = [
                pkgs.go
                pkgs.golangci-lint
              ];
            };
          };
        }
        ++ lib.optional (inputs.generate-go-sri ? flakeModules) {
          imports = [inputs.generate-go-sri.flakeModules.default];

          perSystem.go-sri-hashes.default = {};
        };

      systems = ["x86_64-linux" "aarch64-linux" "aarch64-darwin" "x86_64-darwin"];
      perSystem = {
        config,
        pkgs,
        lib,
        ...
      }: let
        # Build with the Go minor that go.mod (and therefore tailscale.com) targets,
        # even when consumers override nixpkgs via `follows`.
        goDirective = lib.findFirst (lib.hasPrefix "go ") (throw "hoopsnake: go.mod has no go directive") (lib.splitString "\n" (builtins.readFile ./go.mod));
        goMinor = lib.replaceStrings ["."] [""] (lib.versions.majorMinor (lib.removePrefix "go " goDirective));
        buildGoModule = pkgs."buildGo${goMinor}Module" or (throw "hoopsnake needs buildGo${goMinor}Module (from go.mod); bump tailscale.com so go.mod targets a Go version this nixpkgs provides");
      in {
        formatter = pkgs.alejandra;

        packages = {
          default = config.packages.hoopsnake;
          hoopsnake = buildGoModule {
            pname = "hoopsnake";
            version = "0.0.0";
            vendorHash = builtins.readFile ./default.sri;
            subPackages = ["cmd/hoopsnake"];
            src = lib.sourceFilesBySuffices (lib.sources.cleanSource ./.) [".go" ".mod" ".sum"];
            env.CGO_ENABLED = 0;
            meta.mainProgram = "hoopsnake";
          };
        };
      };

      flake.nixosModules.default = import ./nixos/module.nix {
        inherit withSystem;
      };
    });

  inputs = {
    flake-parts.url = "github:hercules-ci/flake-parts";
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    devshell.url = "github:numtide/devshell";
    generate-go-sri.url = "github:antifuchs/generate-go-sri";
  };
}
