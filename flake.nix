{
  description = "System call tracer for macOS using LLDB";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
  };

  outputs =
    inputs@{ flake-parts, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      systems = [
        "aarch64-darwin"
        "x86_64-darwin"
      ];

      perSystem =
        {
          config,
          pkgs,
          lib,
          self',
          ...
        }:
        {
          packages.default = pkgs.stdenv.mkDerivation {
            pname = "strace-macos";
            version = "0.1.0";

            src = ./.;

            nativeBuildInputs = [ pkgs.makeWrapper ];

            installPhase = ''
              mkdir -p $out/libexec/strace-macos $out/bin

              # Copy Python source to libexec
              cp -r strace_macos $out/libexec/strace-macos/

              # Install wrapper script that uses xcrun to find system Python
              substitute ${./strace-macos-wrapper.sh} $out/bin/strace \
                --replace-fail '@PYTHONPATH@' "$out/libexec/strace-macos"
              chmod +x $out/bin/strace
            '';

            meta = {
              description = "System call tracer for macOS using LLDB";
              mainProgram = "strace";
              platforms = pkgs.lib.platforms.darwin;
            };
          };

          checks = lib.mapAttrs' (n: lib.nameValuePair "package-${n}") self'.packages // {
            treefmt =
              pkgs.runCommand "treefmt-check"
                {
                  nativeBuildInputs = [
                    config.formatter
                    pkgs.git
                  ];
                }
                ''
                  cp -r ${inputs.self} source
                  chmod -R +w source
                  cd source
                  # treefmt lists the files to format through git
                  git init --quiet
                  git add .
                  treefmt --no-cache
                  git diff --exit-code
                  touch $out
                '';
          };

          formatter = pkgs.treefmt.withConfig {
            runtimeInputs = [
              pkgs.actionlint
              pkgs.mypy
              pkgs.nixfmt
              pkgs.ruff
            ];
            settings.formatter = {
              actionlint = {
                command = "actionlint";
                includes = [
                  ".github/workflows/*.yml"
                  ".github/workflows/*.yaml"
                ];
              };
              # mypy needs the whole project, not the changed files treefmt passes
              mypy = {
                command = pkgs.runtimeShell;
                options = [
                  "-c"
                  "exec mypy ."
                ];
                includes = [ "*.py" ];
              };
              nixfmt = {
                command = "nixfmt";
                includes = [ "*.nix" ];
              };
              ruff-check = {
                command = "ruff";
                options = [
                  "check"
                  "--fix"
                ];
                includes = [ "*.py" ];
              };
              ruff-format = {
                command = "ruff";
                options = [ "format" ];
                includes = [ "*.py" ];
              };
            };
          };
        };
    };
}
