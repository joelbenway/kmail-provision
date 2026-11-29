# Copyright (c) Joel Benway
# SPDX-License-Identifier: MIT
{
  lib,
  pkgs,
  python3Packages,
}:
python3Packages.buildPythonApplication {
  pname = "kmail-provision";
  version = "0.1.0";
  pyproject = true;

  src = ./.;

  dontUseCmakeConfigure = true;
  dontWrapQtApps = true;

  nativeBuildInputs = [
    pkgs.cmake
    pkgs.pkg-config
    pkgs.qt6.wrapQtAppsHook
    python3Packages.setuptools
    python3Packages.wheel
  ];

  buildInputs = [
    pkgs.qt6.qtbase
    pkgs.qt6Packages.qtkeychain
  ];

  postBuild = ''
    cmake -B build-cpp -DCMAKE_BUILD_TYPE=Release
    cmake --build build-cpp
  '';

  postInstall = ''
    install -Dm0755 build-cpp/kmail-keychain-set "$out/bin/kmail-keychain-set"
  '';

  makeWrapperArgs = [
    "--prefix"
    "PATH"
    ":"
    "${placeholder "out"}/bin:${lib.makeBinPath [
      pkgs.qt6.qttools
      pkgs.kdePackages.akonadi
      pkgs.gnupg
    ]}"
  ];

  postFixup = ''
    wrapQtApp "$out/bin/kmail-keychain-set"
  '';

  nativeCheckInputs = [
    python3Packages.pytestCheckHook
  ];

  pythonImportsCheck = [
    "kmail_provision"
  ];

  meta = {
    description = "Idempotent declarative KMail provisioner for KDE Plasma 6 / Akonadi / QtKeychain";
    homepage = "https://github.com/joelbenway/kmail-provision";
    license = lib.licenses.mit;
    mainProgram = "kmail-provision";
    platforms = lib.platforms.linux;
  };
}
