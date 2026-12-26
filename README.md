# webos-openssh

[简体中文](README.zh-CN.md)

Zero-dependency builder for a **standalone, all-in-one ARMv7 OpenSSH 5.9p1 `.ipk`** package for legacy **HP/Palm webOS 2.x/3.x** devices (HP Veer, Pre 2, Pre 3, TouchPad), plus a cross-platform LAN installer server and a modern **OpenSSH 10+** client wrapper.

> **Security notice:** The bundled upstream binaries (OpenSSH 5.9p1, OpenSSL 0.9.8, zlib 1.2.5, Dropbear 0.52) are legacy ARMv7 builds for end-of-life devices. Use them **only on trusted local networks** and never expose ports 22/222 to the public internet.

## Why this exists

Installing SSH on a classic webOS phone in 2026 normally requires USB `novacom`, WebOS Quick Install, Preware, Optware Bootstrap, and fighting half a dozen incompatibilities with modern clients. This project packages everything into a single self-contained `.ipk` that you can build with Python 3 alone and install over Wi-Fi:

- **Single self-contained `.ipk`:** Bundles OpenSSH 5.9p1 (`sshd`, `ssh`, `scp`, `sftp`, `ssh-keygen`), `sftp-server`, OpenSSL 0.9.8, zlib 1.2.5, and Dropbear 0.52 fallback. No Optware feed setup required.
- **FAT32 `/media/cryptofs` safe:** Ships zero symlinks inside `data.tar.gz` and stages runtime files onto a POSIX-capable filesystem (`/opt` if already POSIX, otherwise `/var/opt` on ext3) so `chmod 600` and `/opt/var/empty` pass `sshd` checks without clobbering existing Optware setups.
- **Unique on-device host key:** By default, no private host key is baked into the `.ipk`. Each device generates its own legacy PEM 2048-bit RSA host key on first boot using its built-in OpenSSH 5.9p1 `ssh-keygen`.
- **On-device control card:** Launcher icon with Start/Restart, Stop, and Refresh controls, live Wi-Fi IP and port 22/222 status, and a Node/Luna service bridged to the root Upstart supervisor.
- **Modern OpenSSH 10+ client ready:** `connect.sh` uses exact legacy algorithm lists (no leading `+`) so `SSH2_MSG_KEXINIT` stays under 300 bytes for Dropbear 0.52, dynamically checks `ssh-dss` support (removed in OpenSSH 10.0), and passes `-O` for legacy SCP.
- **Cross-platform & zero third-party Python deps:** `build.py` and `serve.py` use only the Python 3.8+ standard library (pure-Python `ar`, `tarfile`, and `$1$` MD5-crypt) and work on Linux, macOS, and Windows.

## Requirements

- Python 3.8+ (no `pip install` needed)
- `ssh-keygen` to generate an RSA client key (OpenSSH 5.9p1 does **not** support `ssh-ed25519`)
- Optional: Bash (`connect.sh` works on both Linux Bash 5 and macOS Bash 3.2)

## Quickstart

### 1. Generate a compatible RSA key (skip if you already have one)

OpenSSH 5.9p1 predates Ed25519, so generate a dedicated RSA key:

```bash
ssh-keygen -t rsa -b 2048 -f ~/.ssh/id_rsa_webos
```

### 2. Build the standalone `.ipk`

`build.py` downloads the 5 unmodified upstream Optware ARMv7 archives from webOS Archive on demand, verifies their SHA-256 checksums, and outputs `dist/io.github.plus2z.openssh_5.9.9_armv7.ipk` (plus `dist/openssh.ipk`).

**Key-only (recommended):**

```bash
python3 build.py --pubkey ~/.ssh/id_rsa_webos.pub
```

**Key + randomly generated root password:**

```bash
python3 build.py --pubkey ~/.ssh/id_rsa_webos.pub --random-password
```

**Password only:**

```bash
python3 build.py --random-password
# Recommended over --password (avoids shell history / process list exposure):
python3 build.py --password-prompt
# Or non-interactive via stdin:
printf '%s\n' 'your-strong-password' | python3 build.py --password-stdin
```

**Generic redistributable build** (no pubkey, no host key, no root password hash override):

```bash
python3 build.py --generic
```

> By default, `--pubkey` disables `PasswordAuthentication` and sets a random unguessable MD5-crypt hash only if `root` is blank/locked (because Dropbear rejects locked/blank root accounts even for public-key auth). `PermitEmptyPasswords` is always `no`.

### 3. Install over Wi-Fi

Start the built-in installer portal & Preware feed server:

```bash
python3 serve.py --dir dist --port 8082
```

Open the printed URL (e.g. `http://<host-ip>:8082/`) in the webOS browser and tap **Download openssh.ipk** (or add the URL as a custom feed in Preware), then install and open the **OpenSSH** app on your device.

You can also install `dist/io.github.plus2z.openssh_5.9.9_armv7.ipk` via USB using WebOS Quick Install (the archive includes `pmPostInstall.script` and `pmPreRemove.script`).

### 4. Connect from a modern computer

```bash
# Interactive shell
./connect.sh -i ~/.ssh/id_rsa_webos ssh root@<device-ip>

# Run a single command
./connect.sh -i ~/.ssh/id_rsa_webos ssh root@<device-ip> uname -a

# Copy files with legacy SCP (-O)
./connect.sh -i ~/.ssh/id_rsa_webos put root@<device-ip> ./local.txt /media/internal/
./connect.sh -i ~/.ssh/id_rsa_webos get root@<device-ip> /media/internal/local.txt ./

# SFTP (uses the bundled sftp-server)
./connect.sh -i ~/.ssh/id_rsa_webos sftp root@<device-ip>
```

Port `222` is also enabled as an alternate listener (`-p 222`).

## Build modes & CLI reference

| Flag | Description |
| --- | --- |
| `--pubkey <file>` | Embed one validated `ssh-rsa` public key (`ssh-ed25519` is rejected with an explanation) |
| `--password <str>` | Enable `PasswordAuthentication yes` with the provided root password (avoid on shared systems; prefer `--password-prompt` or `--password-stdin`) |
| `--password-prompt` | Interactively prompt for root password without echoing |
| `--password-stdin` | Read root password from a single line on stdin |
| `--random-password` | Generate a 14-char random root password, print it once, and enable password auth |
| `--generic` | Build a shareable IPK with no pubkey, no host private key, and no root password override |
| `--pregen-host-key` | Pre-generate a legacy PEM host key on the build host (personal builds only) |
| `--output-dir <dir>` | Output directory (default: `dist`) |
| `--upstream-dir <dir>` | Cache directory for upstream Optware `.ipk` files (default: `.cache/upstream`) |
| `--pkg-id <id>` | Override webOS package ID (default: `io.github.plus2z.openssh`) |
| `--version <ver>` | Override package version (default: `5.9.9`) |
| `--vendor <name>` | Override app vendor (default: `Plus2z`) |
| `--maintainer <str>` | Override IPK Maintainer header |
| `--no-short-alias` | Skip creating `<output-dir>/openssh.ipk` |

## Security model

- **No silent `~/.ssh` writes:** `build.py` never reads `~/.ssh/id_rsa.pub` implicitly or writes keys into `~/.ssh/`.
- **No hardcoded default passwords:** `PermitEmptyPasswords` is always `no`, and no weak password (such as `veer`) exists anywhere in the repo.
- **No shared host private key:** Host keys are generated uniquely on each device on first run.
- **Verified upstream downloads:** Every cached or freshly downloaded Optware `.ipk` is checked against its pinned SHA-256 digest before extraction.
- **Graceful stop/restart:** `bootstrap.sh` signals the master PID first so active SSH sessions aren't dropped unnecessarily; `prerm` removes `iptables` rules, Upstart jobs, LS2 service files, and log/status files.

## Troubleshooting

- **`Unsupported key type 'ssh-ed25519'`:** OpenSSH 5.9p1 only supports `ssh-rsa`. Create a dedicated key with `ssh-keygen -t rsa -b 2048 -f ~/.ssh/id_rsa_webos`.
- **Modern OpenSSH hangs or resets against Dropbear 0.52:** Do **not** use `+diffie-hellman-...` in `~/.ssh/config`. On OpenSSH 10+, `+` appends to post-quantum defaults and bloats `SSH2_MSG_KEXINIT` past 1500 bytes. Use `./connect.sh`, which specifies exact legacy algorithm lists.
- **Cannot reach `http://<host-ip>:8082/` from the phone:** Allow TCP port `8082` in your host firewall, and if you run a TUN/VPN proxy, ensure your LAN subnet bypasses the tunnel.
- **On-device logs:** Check `/media/internal/openssh-bootstrap.log` and `/media/internal/openssh-status.txt`.

## Running tests

```bash
python3 -m unittest discover -s tests -v
bash -n connect.sh
```

To also run the real-upstream integration test against a local cache directory:

```bash
WEBOS_UPSTREAM_DIR=.cache/upstream python3 -m unittest discover -s tests -v
```

## License

This repository's code and templates are licensed under the [MIT License](LICENSE). Upstream ARMv7 binaries fetched by `build.py` remain under their respective licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
