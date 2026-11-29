{
  description = "Idempotent declarative KMail provisioner for KDE Plasma 6 / Akonadi / QtKeychain";

  inputs.nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";

  outputs = {
    self,
    nixpkgs,
  }: let
    supportedSystems = ["x86_64-linux" "aarch64-linux"];
    forEachSupportedSystem = f:
      nixpkgs.lib.genAttrs supportedSystems (system:
        f {
          inherit system;
          pkgs = import nixpkgs {inherit system;};
        });
  in {
    packages = forEachSupportedSystem ({pkgs, ...}: let
      pkg = pkgs.callPackage ./package.nix {};
    in {
      default = pkg;
      kmail-provision = pkg;
    });

    overlays.default = final: prev: {
      kmail-provision = final.callPackage ./package.nix {};
    };

    checks = forEachSupportedSystem ({system, ...}: {
      default = self.packages.${system}.default;
    });

    devShells = forEachSupportedSystem ({pkgs, ...}: {
      default = pkgs.mkShell {
        packages = [
          pkgs.cmake
          pkgs.pkg-config
          pkgs.python3
          pkgs.python3Packages.pytest
          pkgs.qt6.qtbase
          pkgs.qt6Packages.qtkeychain
        ];
      };
    });
  };
}
