# kmail-provision

Idempotent declarative KMail account provisioner for KDE Plasma 6, Akonadi, and QtKeychain.

`kmail-provision` reconciles KMail SMTP transports (`mailtransports`), email identities (`emailidentities` / `emaildefaults`), Akonadi IMAP resources, QtKeychain/KWallet credentials, and optional OpenPGP key bindings from a single JSON specification — while preserving unmanaged accounts, manual KConfig customizations, and running safely from a `systemd --user` oneshot service.

## Install

### As a Nix flake input

```nix
# flake.nix
inputs.kmail-provision = {
  url = "github:joelbenway/kmail-provision";
  inputs.nixpkgs.follows = "nixpkgs";
};
```

Then install the package in NixOS or Home Manager:

```nix
{ inputs, pkgs, ... }:
{
  home.packages = [
    inputs.kmail-provision.packages.${pkgs.stdenv.hostPlatform.system}.default
  ];
}
```

### As an overlay

```nix
nixpkgs.overlays = [ inputs.kmail-provision.overlays.default ];
```

### From source

```bash
nix run github:joelbenway/kmail-provision -- --status
```

Non-Nix builds require Python 3.10+ (stdlib only), CMake, Qt6 Core, and `qt6keychain` for the `kmail-keychain-set` helper binary, plus `qdbus`, `akonadictl`, and `gpg` at runtime:

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
pip install .
```

## CLI

```
kmail-provision [--config PATH] [--config-dir PATH] [--state-file PATH]
                [--wait-seconds N] [--dry-run] [--prune] [--status]
                [--verbose] [--version]
```

- `--config`: Path to the decrypted JSON account specification (required unless `--status` is specified).
- `--config-dir`: KDE config directory (default: `$XDG_CONFIG_HOME` or `~/.config`).
- `--state-file`: Managed ID state manifest path (default: `$XDG_DATA_HOME/kmail-provision/state.json` or `~/.local/share/kmail-provision/state.json`).
- `--wait-seconds`: Seconds to wait for Akonadi and KWallet/Secret Service readiness (default: `30`).
- `--dry-run`: Print planned changes with secrets redacted without mutating KConfig, state, keychain, or starting Akonadi.
- `--prune`: Remove previously managed accounts, transports, and identities no longer present in `--config`. Unmanaged entries are never touched.
- `--status`: Print a non-mutating status summary of managed entries and Akonadi state without starting Akonadi.
- `--verbose`: Enable debug logging.
- `--version`: Print the version and exit.

### Exit codes

- `0`: Success (up to date or reconciled cleanly).
- `1`: Configuration or schema validation error (raw secret values are never echoed).
- `2`: Session not ready (Akonadi unavailable or KWallet/Secret Service locked). Safe to retry via systemd `RestartForceExitStatus=2`; no files or state are mutated.
- `3`: Runtime provisioning error.

## Configuration schema

A JSON object with `version: 1` and a non-empty `accounts` array:

```json
{
  "version": 1,
  "defaultAccount": "gmail-main",
  "defaultIdentity": "gmail-main",
  "accounts": [
    {
      "id": "gmail-main",
      "provider": "gmail",
      "name": "Personal Gmail",
      "realName": "Alice Example",
      "email": "alice@gmail.com",
      "password": "abcd efgh ijkl mnop",
      "gpg": {
        "enable": true,
        "key": "auto",
        "signByDefault": false,
        "encryptByDefault": false
      },
      "aliases": [
        {
          "id": "alias-work",
          "name": "Work Alias",
          "realName": "Alice Example",
          "email": "alice@work.example"
        }
      ]
    },
    {
      "id": "custom-mail",
      "provider": "custom",
      "name": "Fastmail",
      "realName": "Alice Example",
      "email": "alice@custom.example",
      "password": "secret-app-password",
      "imap": {
        "host": "imap.custom.example",
        "port": 993,
        "username": "alice@custom.example",
        "safety": "SSL",
        "auth": "PLAIN",
        "intervalCheckMinutes": 5,
        "disconnectedMode": true
      },
      "smtp": {
        "host": "smtp.custom.example",
        "port": 465,
        "username": "alice@custom.example",
        "encryption": "SSL",
        "auth": "PLAIN"
      }
    }
  ]
}
```

### Provider presets

- **`gmail`**: Defaults to `imap.gmail.com:993` (`SSL`, `PLAIN`) and `smtp.gmail.com:465` (`SSL`, `PLAIN`), stripping spaces from Gmail 16-character App Passwords.
- **`custom`**: Requires explicit `imap.host` and `smtp.host` and preserves exact password whitespace.
- **`aliases`**: Inherit the parent account's SMTP transport unless an alias defines its own `smtp` block.
- **`gpg`**: Optional per-account or per-alias OpenPGP configuration. `key: "auto"` runs `gpg --list-secret-keys --with-colons`, filtering out revoked/expired/disabled/invalid keys and binding only on an unambiguous email match. An explicit 16- or 40-hex-character fingerprint skips the `gpg` subprocess.

Valid enum values:
- `imap.safety`: `SSL`, `STARTTLS`, `None`
- `imap.auth`: `LOGIN`, `PLAIN`, `CRAM_MD5`, `DIGEST_MD5`, `GSSAPI`, `NTLM`, `CLEAR`, `ANONYMOUS`, `XOAUTH2`
- `smtp.encryption`: `SSL`, `TLS`, `None`
- `smtp.auth`: all `imap.auth` values plus `APOP`

## Safety and architecture

- **Keychain helper (`kmail-keychain-set`)**: A minimal C++ Qt6Keychain binary reads UTF-8 secrets from stdin (EOF-delimited, exact bytes preserved, leading U+FEFF BOM rejected), skips writes when already identical, verifies persistence via read-back, and never logs secrets.
- **Secretless state manifest**: Written atomically with mode `0600`; stores only deterministic transport IDs, identity UOIDs, and Akonadi resource identifiers (no passwords or email addresses).
- **Line-preserving atomic KConfig merges**: Preserves KDE key casing, `$e` suffixes, comments, and unmanaged groups, retrying safely on concurrent external edits.
- **Session readiness & crash recovery**: Checks KWallet and Akonadi readiness before mutating; checkpoints created resources and pending restarts/saves so interrupted runs resume idempotently.

## Dependencies

- **Build**: Python 3.10+, `setuptools`, `cmake`, `pkg-config`, `qt6.qtbase`, `qt6Packages.qtkeychain`.
- **Runtime**: `qdbus` (`qt6.qttools`), `akonadictl` (`kdePackages.akonadi`), `gpg` (`gnupg`), and a running KDE Plasma 6 KWallet / Secret Service session.

## Development

```bash
# build package + C++ helper and run full pytest suite
nix flake check --show-trace

# interactive dev shell
nix develop
pytest -v
```

## License

MIT. See [LICENSE](LICENSE).
