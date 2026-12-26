#!/usr/bin/env python3
"""Zero-dependency builder for a standalone ARMv7 OpenSSH IPK for HP/Palm webOS 2.x/3.x.

Uses only the Python 3.8+ standard library (pure-Python ar, tarfile, and md5-crypt).
Downloads unmodified upstream Optware ARMv7 packages on demand from webOS Archive
and verifies their SHA-256 digests before extraction.
"""

import argparse
import base64
import binascii
import getpass
import gzip
import hashlib
import json
import os
import re
import secrets
import shutil
import string
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))

DEFAULT_PKG_ID = "io.github.plus2z.openssh"
DEFAULT_PKG_VER = "5.9.9"
DEFAULT_VENDOR = "Plus2z"
DEFAULT_MAINTAINER = "Howard Lai <plus2z@outlook.com>"
DEFAULT_BASE_URL = "http://stacks.webosarchive.org/feeds/ipkg.preware.net/optware/armv7"

# filename -> (src_app_id, sha256, size_bytes)
UPSTREAM_PACKAGES: Dict[str, Tuple[str, str, int]] = {
    "mobi.optware.openssh_5.9.1-4_armv7.ipk": (
        "mobi.optware.openssh",
        "288197d8667c2857500a6069b257bb758ff24f27003f5110485f44a32cdd050a",
        909726,
    ),
    "mobi.optware.openssh-sftp-server_5.9.1-1_armv7.ipk": (
        "mobi.optware.openssh-sftp-server",
        "96effc9af391c992bdf2904f25ff76e5cf41cf6c0f9f5192a2642ef9572a20f1",
        35630,
    ),
    "mobi.optware.openssl_0.9.8.1-2_armv7.ipk": (
        "mobi.optware.openssl",
        "02e3c7e5d25a8d0b02d73bae155314a4730b8b3e730fe30c7ea0de669f4a0bb0",
        858776,
    ),
    "mobi.optware.zlib_1.2.5-1_armv7.ipk": (
        "mobi.optware.zlib",
        "3d4b5b2da48318905367e8972399de449886f09b92a4766150fe55f8a2bab88e",
        55822,
    ),
    "mobi.optware.dropbear_0.52-15_armv7.ipk": (
        "mobi.optware.dropbear",
        "25d23c3a6a85d45ec4ebb42b431ce43560da948c86d892e2657aa110b631f0f5",
        108180,
    ),
}

_AR_MAGIC = b"!<arch>\n"
_MD5_CRYPT_ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _to64(value: int, count: int) -> str:
    out = []
    for _ in range(count):
        out.append(_MD5_CRYPT_ITOA64[value & 0x3F])
        value >>= 6
    return "".join(out)


def md5_crypt(password: str, salt: Optional[str] = None) -> str:
    """Compute POSIX/glibc MD5-crypt ($1$<salt>$<hash>) in pure Python.

    Works on all Python 3 versions including 3.13+ where stdlib `crypt` was removed.
    """
    if salt is None:
        salt = "".join(secrets.choice(_MD5_CRYPT_ITOA64) for _ in range(8))
    if salt.startswith("$1$"):
        salt = salt[3:]
    salt = salt.split("$", 1)[0][:8]

    pw_b = password.encode("utf-8")
    salt_b = salt.encode("ascii")

    ctx = hashlib.md5(pw_b + b"$1$" + salt_b)
    alt = hashlib.md5(pw_b + salt_b + pw_b).digest()

    length = len(pw_b)
    i = length
    while i > 0:
        ctx.update(alt[: min(16, i)])
        i -= 16

    i = length
    while i:
        ctx.update(b"\x00" if (i & 1) else pw_b[:1])
        i >>= 1

    final = ctx.digest()

    for i in range(1000):
        c = hashlib.md5()
        c.update(pw_b if (i & 1) else final)
        if i % 3:
            c.update(salt_b)
        if i % 7:
            c.update(pw_b)
        c.update(final if (i & 1) else pw_b)
        final = c.digest()

    parts = [
        _to64((final[0] << 16) | (final[6] << 8) | final[12], 4),
        _to64((final[1] << 16) | (final[7] << 8) | final[13], 4),
        _to64((final[2] << 16) | (final[8] << 8) | final[14], 4),
        _to64((final[3] << 16) | (final[9] << 8) | final[15], 4),
        _to64((final[4] << 16) | (final[10] << 8) | final[5], 4),
        _to64(final[11], 2),
    ]
    return f"$1${salt}${''.join(parts)}"


def extract_ar_members(ar_path: str, dest_dir: str) -> Dict[str, str]:
    """Extract a standard GNU/Debian `ar` archive using pure Python."""
    os.makedirs(dest_dir, exist_ok=True)
    extracted: Dict[str, str] = {}
    with open(ar_path, "rb") as f:
        magic = f.read(8)
        if magic != _AR_MAGIC:
            raise ValueError(f"Not a valid ar archive: {ar_path}")
        extended_names = b""
        while True:
            hdr = f.read(60)
            if not hdr:
                break
            if len(hdr) != 60 or hdr[58:60] != b"`\n":
                raise ValueError(f"Corrupt ar member header in {ar_path}")
            raw_name = hdr[0:16].decode("ascii", errors="strict")
            size = int(hdr[48:58].decode("ascii").strip())
            data = f.read(size)
            if len(data) != size:
                raise ValueError(f"Truncated ar member in {ar_path}")
            if size % 2 == 1:
                f.read(1)

            name = raw_name.strip()
            if name == "/":
                # Symbol table, ignore
                continue
            if name == "//":
                extended_names = data
                continue
            if name.startswith("/") and name[1:].isdigit():
                off = int(name[1:])
                end = extended_names.find(b"/\n", off)
                if end == -1:
                    end = extended_names.find(b"\n", off)
                name = extended_names[off:end].decode("ascii", errors="strict").rstrip("/")
            else:
                name = name.rstrip("/")

            safe_name = os.path.basename(name)
            if not safe_name or safe_name in (".", ".."):
                raise ValueError(f"Invalid ar member name {name!r} in {ar_path}")
            out_path = os.path.join(dest_dir, safe_name)
            with open(out_path, "wb") as out_f:
                out_f.write(data)
            extracted[safe_name] = out_path
    return extracted


def write_ar_archive(out_path: str, members: List[Tuple[str, str, int]]) -> None:
    """Write a GNU/Debian `ar` archive (with `//` string table for >15-char names)."""
    mtime = 0
    long_offsets: Dict[str, int] = {}
    strtab = bytearray()
    for member_name, _src_path, _mode in members:
        if not member_name.isascii():
            raise ValueError(f"ar member name must be ASCII: {member_name!r}")
        if len(member_name) >= 16:
            long_offsets[member_name] = len(strtab)
            strtab.extend(f"{member_name}/\n".encode("ascii"))

    with open(out_path, "wb") as out_f:
        out_f.write(_AR_MAGIC)
        if strtab:
            hdr = f"{'//':<16}{'':<32}{len(strtab):<10}`\n".encode("ascii")
            assert len(hdr) == 60
            out_f.write(hdr)
            out_f.write(strtab)
            if len(strtab) % 2 == 1:
                out_f.write(b"\n")

        for member_name, src_path, mode in members:
            with open(src_path, "rb") as src_f:
                data = src_f.read()
            if member_name in long_offsets:
                field_name = f"/{long_offsets[member_name]}"
            else:
                field_name = f"{member_name}/"
            header = (
                f"{field_name:<16}"
                f"{mtime:<12}"
                f"{0:<6}"
                f"{0:<6}"
                f"{mode & 0o777:<8o}"
                f"{len(data):<10}"
                "`\n"
            ).encode("ascii")
            assert len(header) == 60
            out_f.write(header)
            out_f.write(data)
            if len(data) % 2 == 1:
                out_f.write(b"\n")


def safe_extract_tar(tar_path: str, dest_dir: str) -> None:
    """Safely extract a tar.gz archive preventing path traversal."""
    dest_real = os.path.realpath(dest_dir)
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            member_path = member.name
            if member_path.startswith("/") or ".." in member_path.split("/"):
                raise ValueError(f"Unsafe path in tar archive {tar_path}: {member_path}")
            target = os.path.realpath(os.path.join(dest_real, member_path))
            if not (target == dest_real or target.startswith(dest_real + os.sep)):
                raise ValueError(f"Path escapes extraction dir in {tar_path}: {member_path}")
        if sys.version_info >= (3, 12):
            tf.extractall(dest_real, filter="data")
        else:
            tf.extractall(dest_real)


def create_targz(src_dir: str, out_path: str, forbid_links: bool = False) -> None:
    """Create a deterministic root:root .tar.gz with directory modes normalized to 0755."""
    items: List[Tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(src_dir):
        dirnames.sort()
        filenames.sort()
        rel_dir = os.path.relpath(dirpath, src_dir)
        arc_dir = "." if rel_dir == "." else f"./{rel_dir.replace(os.sep, '/')}"
        items.append((arc_dir, dirpath))
        for fn in filenames:
            fp = os.path.join(dirpath, fn)
            rel_f = os.path.relpath(fp, src_dir)
            arc_f = f"./{rel_f.replace(os.sep, '/')}"
            if forbid_links and os.path.islink(fp):
                raise ValueError(f"Symlink forbidden inside data.tar.gz (FAT32 compat): {arc_f}")
            items.append((arc_f, fp))

    with open(out_path, "wb") as raw_f:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_f, mtime=0) as gz_f:
            with tarfile.open(fileobj=gz_f, mode="w", format=tarfile.USTAR_FORMAT) as tf:
                for arcname, full_path in items:
                    st = os.lstat(full_path)
                    info = tarfile.TarInfo(name=arcname)
                    info.uid = 0
                    info.gid = 0
                    info.uname = "root"
                    info.gname = "root"
                    info.mtime = 0
                    if os.path.isdir(full_path) and not os.path.islink(full_path):
                        info.type = tarfile.DIRTYPE
                        info.mode = 0o755
                        info.size = 0
                        tf.addfile(info)
                    elif os.path.islink(full_path):
                        if forbid_links:
                            raise ValueError(f"Symlink forbidden inside data.tar.gz: {arcname}")
                        info.type = tarfile.SYMTYPE
                        info.linkname = os.readlink(full_path)
                        info.mode = 0o777
                        tf.addfile(info)
                    else:
                        if forbid_links and st.st_nlink > 1:
                            # Regular copy check not needed here; ensure no tar hardlinks emitted
                            pass
                        info.type = tarfile.REGTYPE
                        info.mode = st.st_mode & 0o777
                        info.size = st.st_size
                        with open(full_path, "rb") as data_f:
                            tf.addfile(info, data_f)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_upstream_file(path: str, expected_sha256: str) -> None:
    actual = sha256_file(path)
    if actual.lower() != expected_sha256.lower():
        raise ValueError(
            f"SHA-256 mismatch for {os.path.basename(path)}:\n"
            f"  expected: {expected_sha256}\n"
            f"  actual:   {actual}"
        )


def ensure_upstream_packages(
    upstream_dir: str,
    base_url: str = DEFAULT_BASE_URL,
    skip_verify: bool = False,
) -> Dict[str, str]:
    """Download missing upstream IPKs and verify SHA-256 digests."""
    os.makedirs(upstream_dir, exist_ok=True)
    paths: Dict[str, str] = {}
    for filename, (_src_app_id, expected_sha256, _expected_size) in UPSTREAM_PACKAGES.items():
        local_path = os.path.join(upstream_dir, filename)
        if not os.path.isfile(local_path) or os.path.getsize(local_path) == 0:
            url = f"{base_url.rstrip('/')}/{filename}"
            print(f"[INFO] Downloading upstream component: {url}")
            tmp_path = local_path + ".part"
            try:
                with urllib.request.urlopen(url, timeout=60) as resp, open(tmp_path, "wb") as out_f:
                    shutil.copyfileobj(resp, out_f)
                os.replace(tmp_path, local_path)
            except urllib.error.URLError as exc:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
                raise RuntimeError(f"Failed to download {url}: {exc}") from exc
        if not skip_verify:
            verify_upstream_file(local_path, expected_sha256)
        paths[filename] = local_path
    return paths


def validate_rsa_pubkey(pubkey_path: str) -> str:
    """Validate that pubkey_path contains exactly one OpenSSH `ssh-rsa` public key."""
    if not os.path.isfile(pubkey_path):
        raise ValueError(f"Public key file not found: {pubkey_path}")
    with open(pubkey_path, "r", encoding="utf-8") as f:
        lines = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]
    if len(lines) != 1:
        raise ValueError(
            f"Expected exactly 1 public key line in {pubkey_path}, found {len(lines)}"
        )
    parts = lines[0].split()
    if len(parts) < 2:
        raise ValueError(f"Malformed SSH public key in {pubkey_path}")
    key_type, key_blob = parts[0], parts[1]
    if key_type != "ssh-rsa":
        raise ValueError(
            f"Unsupported key type '{key_type}' in {pubkey_path}. "
            "OpenSSH 5.9p1 on webOS only supports 'ssh-rsa' keys (generate one with: "
            "ssh-keygen -t rsa -b 2048 -f ~/.ssh/id_rsa_webos)."
        )
    try:
        decoded = base64.b64decode(key_blob.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise ValueError(f"Invalid base64 key blob in {pubkey_path}: {exc}") from exc
    if len(decoded) < 32 or not decoded[4:11] == b"ssh-rsa":
        raise ValueError(f"Key blob does not appear to be a valid ssh-rsa key: {pubkey_path}")

    if len(parts) >= 3:
        comment = " ".join(parts[2:]).replace("'", "").replace("\r", "").replace("\n", "")
        return f"{key_type} {key_blob} {comment}".strip()
    return f"{key_type} {key_blob}"


def render_template(template_path: str, replacements: Dict[str, str]) -> str:
    with open(template_path, "r", encoding="utf-8") as f:
        text = f.read()
    for key, val in replacements.items():
        text = text.replace(key, val)
    return text


def write_text_file(path: str, content: str, mode: int) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)
    os.chmod(path, mode)


def check_shell_syntax(script_paths: List[str]) -> None:
    sh_bin = shutil.which("sh")
    if not sh_bin:
        print("[WARN] 'sh' not found on PATH; skipping shell syntax checks")
        return
    for path in script_paths:
        subprocess.run([sh_bin, "-n", path], check=True)


def generate_random_password(length: int = 14) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def validate_pkg_id(pkg_id: str) -> str:
    if not pkg_id or not re.fullmatch(r"[A-Za-z0-9._-]+", pkg_id):
        raise ValueError(
            f"Invalid package ID {pkg_id!r}: only ASCII letters, digits, '.', '_', and '-' are allowed"
        )
    if pkg_id in (".", "..") or ".." in pkg_id:
        raise ValueError(f"Invalid package ID {pkg_id!r}")
    return pkg_id


def validate_pkg_version(pkg_ver: str) -> str:
    if not pkg_ver or not re.fullmatch(r"[A-Za-z0-9.+~_-]+", pkg_ver):
        raise ValueError(
            f"Invalid package version {pkg_ver!r}: only ASCII letters, digits, '.', '+', '~', '_', and '-' are allowed"
        )
    return pkg_ver


def build_ipk(
    *,
    output_dir: str,
    upstream_dir: str,
    pkg_id: str = DEFAULT_PKG_ID,
    pkg_ver: str = DEFAULT_PKG_VER,
    vendor: str = DEFAULT_VENDOR,
    maintainer: str = DEFAULT_MAINTAINER,
    pubkey_path: Optional[str] = None,
    password: Optional[str] = None,
    random_password: bool = False,
    generic: bool = False,
    pregen_host_key: bool = False,
    short_alias: bool = True,
    base_url: str = DEFAULT_BASE_URL,
    skip_verify: bool = False,
) -> Tuple[str, Optional[str]]:
    """Build the standalone OpenSSH IPK and return (out_ipk_path, generated_password)."""
    pkg_id = validate_pkg_id(pkg_id)
    pkg_ver = validate_pkg_version(pkg_ver)
    if generic and (pubkey_path or pregen_host_key or password or random_password):
        raise ValueError(
            "--generic cannot be combined with --pubkey, --password, --random-password, or --pregen-host-key"
        )
    if password is not None and random_password:
        raise ValueError("Choose either --password or --random-password, not both")

    embedded_pubkey = ""
    if pubkey_path:
        embedded_pubkey = validate_rsa_pubkey(pubkey_path)

    generated_password: Optional[str] = None
    password_auth = "no"
    root_pw_hash = ""
    auth_summary = ""

    if generic:
        password_auth = "yes"
        root_pw_hash = ""
        auth_summary = "Generic build (add authorized_keys or set root password)"
    else:
        if random_password:
            generated_password = generate_random_password(14)
            password_auth = "yes"
            root_pw_hash = md5_crypt(generated_password)
        elif password is not None:
            if not password:
                raise ValueError("--password must not be empty")
            password_auth = "yes"
            root_pw_hash = md5_crypt(password)

        if embedded_pubkey and password_auth == "yes":
            auth_summary = "RSA Public Key + Password"
        elif embedded_pubkey:
            password_auth = "no"
            # Random unguessable hash only unlocks locked/blank root for Dropbear pubkey auth.
            root_pw_hash = md5_crypt(secrets.token_urlsafe(32))
            auth_summary = "RSA Public Key Only"
        elif password_auth == "yes":
            auth_summary = "Password Only"
        else:
            raise ValueError("No authentication mode selected")

    upstream_paths = ensure_upstream_packages(
        upstream_dir=upstream_dir,
        base_url=base_url,
        skip_verify=skip_verify,
    )

    os.makedirs(output_dir, exist_ok=True)
    app_version = pkg_ver.replace("-", ".") if pkg_ver.count(".") < 2 else pkg_ver.split("-")[0]
    service_id = f"{pkg_id}.service"
    out_ipk = os.path.join(output_dir, f"{pkg_id}_{pkg_ver}_armv7.ipk")

    device_dir = os.path.join(REPO_ROOT, "device")
    icon_src = os.path.join(REPO_ROOT, "assets", "icon.png")
    if not os.path.isfile(icon_src):
        raise FileNotFoundError(f"Missing static icon asset: {icon_src}")

    with tempfile.TemporaryDirectory(prefix="webos_openssh_build_") as work_dir:
        data_root = os.path.join(work_dir, "data")
        ctrl_root = os.path.join(work_dir, "control")
        app_dir = os.path.join(data_root, "usr", "palm", "applications", pkg_id)
        opt_dir = os.path.join(app_dir, "opt")
        os.makedirs(opt_dir, exist_ok=True)
        os.makedirs(ctrl_root, exist_ok=True)

        # Merge upstream ARMv7 payloads
        for filename, (src_app_id, _sha, _sz) in UPSTREAM_PACKAGES.items():
            with tempfile.TemporaryDirectory(prefix="pkg_") as pkg_tmp:
                members = extract_ar_members(upstream_paths[filename], pkg_tmp)
                if "data.tar.gz" not in members:
                    raise ValueError(f"Upstream IPK missing data.tar.gz: {filename}")
                extract_dir = os.path.join(pkg_tmp, "extracted")
                os.makedirs(extract_dir, exist_ok=True)
                safe_extract_tar(members["data.tar.gz"], extract_dir)
                src_opt = os.path.join(extract_dir, "usr", "palm", "applications", src_app_id, "opt")
                if os.path.isdir(src_opt):
                    shutil.copytree(src_opt, opt_dir, symlinks=False, dirs_exist_ok=True)

        # Ensure required runtime directories exist (no symlinks inside data.tar.gz for FAT32)
        for rel in ("var/empty", "var/run", "etc/openssh", "etc/dropbear", "lib"):
            os.makedirs(os.path.join(opt_dir, rel), exist_ok=True)

        openssh_etc = os.path.join(opt_dir, "etc", "openssh")
        rsa_key = os.path.join(openssh_etc, "ssh_host_rsa_key")
        for stale in (rsa_key, rsa_key + ".pub"):
            if os.path.exists(stale):
                os.remove(stale)

        if pregen_host_key:
            keygen = shutil.which("ssh-keygen")
            if not keygen:
                raise RuntimeError("ssh-keygen is required for --pregen-host-key")
            subprocess.run(
                [keygen, "-q", "-m", "PEM", "-t", "rsa", "-b", "2048", "-N", "", "-f", rsa_key, "-C", "webos-host"],
                check=True,
            )
            with open(rsa_key, "r", encoding="utf-8") as f:
                if "BEGIN RSA PRIVATE KEY" not in f.readline():
                    raise RuntimeError("Host key is not in legacy PEM format; OpenSSH 5.9 would reject it")
            os.chmod(rsa_key, 0o600)

        default_sshd_conf = (
            "# Standalone OpenSSH 5.9p1 configuration for webOS\n"
            "Port 22\n"
            "Port 222\n"
            "Protocol 2\n"
            "AddressFamily inet\n"
            "ListenAddress 0.0.0.0\n"
            "HostKey /opt/etc/openssh/ssh_host_rsa_key\n"
            "SyslogFacility AUTH\n"
            "LogLevel INFO\n"
            "LoginGraceTime 2m\n"
            "PermitRootLogin yes\n"
            "StrictModes no\n"
            "MaxAuthTries 6\n"
            "RSAAuthentication yes\n"
            "PubkeyAuthentication yes\n"
            "AuthorizedKeysFile .ssh/authorized_keys\n"
            f"PasswordAuthentication {password_auth}\n"
            "PermitEmptyPasswords no\n"
            "ChallengeResponseAuthentication no\n"
            "AllowTcpForwarding yes\n"
            "X11Forwarding no\n"
            "PrintMotd no\n"
            "TCPKeepAlive yes\n"
            "UsePrivilegeSeparation no\n"
            "UseDNS no\n"
            "PidFile /opt/var/run/sshd.pid\n"
            "Subsystem sftp /opt/libexec/sftp-server\n"
        )
        write_text_file(os.path.join(openssh_etc, "sshd_config"), default_sshd_conf, 0o644)

        replacements = {
            "@@APPID@@": pkg_id,
            "@@SERVICE_ID@@": service_id,
            "@@PKG_VER@@": pkg_ver,
            "@@PUBKEY@@": embedded_pubkey.replace("'", ""),
            "@@PASSWORD_AUTH@@": password_auth,
            "@@ROOT_PW_HASH@@": root_pw_hash,
            "@@AUTH_SUMMARY@@": auth_summary,
        }

        bootstrap_path = os.path.join(app_dir, "bootstrap.sh")
        write_text_file(
            bootstrap_path,
            render_template(os.path.join(device_dir, "bootstrap.sh"), replacements),
            0o755,
        )

        # App launcher metadata, icon, card UI
        appinfo = (
            json.dumps(
                {
                    "title": "OpenSSH",
                    "id": pkg_id,
                    "version": app_version,
                    "vendor": vendor,
                    "type": "web",
                    "main": "index.html",
                    "icon": "icon.png",
                    "uiRevision": 2,
                },
                indent=4,
            )
            + "\n"
        )
        write_text_file(os.path.join(app_dir, "appinfo.json"), appinfo, 0o644)
        shutil.copyfile(icon_src, os.path.join(app_dir, "icon.png"))
        os.chmod(os.path.join(app_dir, "icon.png"), 0o644)

        write_text_file(
            os.path.join(app_dir, "index.html"),
            render_template(os.path.join(device_dir, "index.html"), replacements),
            0o644,
        )

        # On-device Node/Luna JS service
        service_dir = os.path.join(data_root, "usr", "palm", "services", service_id)
        for name in ("services.json", "sources.json", "service.js"):
            write_text_file(
                os.path.join(service_dir, name),
                render_template(os.path.join(device_dir, name), replacements),
                0o644,
            )

        # packageinfo.json
        packages_dir = os.path.join(data_root, "usr", "palm", "packages", pkg_id)
        packageinfo = (
            json.dumps(
                {
                    "id": pkg_id,
                    "package_format_version": 2,
                    "loc_name": "OpenSSH",
                    "version": app_version,
                    "vendor": vendor,
                    "icon": "icon.png",
                    "app": pkg_id,
                    "services": [service_id],
                },
                indent=4,
            )
            + "\n"
        )
        write_text_file(os.path.join(packages_dir, "packageinfo.json"), packageinfo, 0o644)

        # Control files and WOSQI lifecycle scripts
        postinst_text = render_template(os.path.join(device_dir, "postinst"), replacements)
        prerm_text = render_template(os.path.join(device_dir, "prerm"), replacements)
        control_text = (
            f"Package: {pkg_id}\n"
            f"Version: {pkg_ver}\n"
            "Architecture: armv7\n"
            f"Maintainer: {maintainer}\n"
            "Description: Standalone OpenSSH 5.9p1 + SFTP + Dropbear fallback for webOS\n"
            "Section: Utilities\n"
            "Priority: optional\n"
            'Source: { "Feed":"Custom", "Type":"Application", "Category":"Utilities", '
            '"Title":"OpenSSH Standalone", '
            '"FullDescription":"Self-contained OpenSSH 5.9p1 server with launcher control card, '
            'POSIX /opt runtime staging, Dropbear 0.52 fallback, SFTP server, OpenSSL 0.9.8, '
            'and zlib 1.2.5 for ARMv7 HP/Palm webOS 2.x/3.x. Dual port 22/222." }\n'
        )

        postinst_path = os.path.join(ctrl_root, "postinst")
        prerm_path = os.path.join(ctrl_root, "prerm")
        pm_postinst_path = os.path.join(work_dir, "pmPostInstall.script")
        pm_prerm_path = os.path.join(work_dir, "pmPreRemove.script")
        debian_binary_path = os.path.join(work_dir, "debian-binary")

        write_text_file(os.path.join(ctrl_root, "control"), control_text, 0o644)
        write_text_file(postinst_path, postinst_text, 0o755)
        write_text_file(prerm_path, prerm_text, 0o755)
        write_text_file(pm_postinst_path, postinst_text, 0o755)
        write_text_file(pm_prerm_path, prerm_text, 0o755)
        write_text_file(debian_binary_path, "2.0\n", 0o644)

        # Strip any symlinks inside data_root before creating data.tar.gz (FAT32 compat)
        for dirpath, _dirnames, filenames in os.walk(data_root):
            for fn in filenames:
                fp = os.path.join(dirpath, fn)
                if os.path.islink(fp):
                    os.unlink(fp)

        check_shell_syntax([bootstrap_path, postinst_path, prerm_path])

        control_tar = os.path.join(work_dir, "control.tar.gz")
        data_tar = os.path.join(work_dir, "data.tar.gz")
        create_targz(ctrl_root, control_tar, forbid_links=False)
        create_targz(data_root, data_tar, forbid_links=True)

        tmp_ipk = out_ipk + ".tmp"
        write_ar_archive(
            tmp_ipk,
            [
                ("debian-binary", debian_binary_path, 0o100644),
                ("control.tar.gz", control_tar, 0o100644),
                ("data.tar.gz", data_tar, 0o100644),
                ("pmPostInstall.script", pm_postinst_path, 0o100755),
                ("pmPreRemove.script", pm_prerm_path, 0o100755),
            ],
        )
        os.replace(tmp_ipk, out_ipk)

    if short_alias:
        alias_path = os.path.join(output_dir, "openssh.ipk")
        if os.path.abspath(out_ipk) != os.path.abspath(alias_path):
            shutil.copyfile(out_ipk, alias_path)

    return out_ipk, generated_password


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build a standalone zero-dependency ARMv7 OpenSSH IPK for HP/Palm webOS.",
        epilog=(
            "Examples:\n"
            "  python3 build.py --pubkey ~/.ssh/id_rsa_webos.pub\n"
            "  python3 build.py --pubkey ~/.ssh/id_rsa_webos.pub --random-password\n"
            "  python3 build.py --generic\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    auth = parser.add_argument_group("Authentication mode (choose at least one)")
    auth.add_argument("--pubkey", help="Path to an ssh-rsa public key file to embed")
    auth.add_argument(
        "--password",
        help="Set root password and enable PasswordAuthentication (prefer --password-prompt or --password-stdin to avoid shell history)",
    )
    auth.add_argument(
        "--password-prompt",
        action="store_true",
        help="Interactively prompt for root password without echoing (recommended over --password)",
    )
    auth.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read root password from a single line on stdin",
    )
    auth.add_argument(
        "--random-password",
        action="store_true",
        help="Generate a random root password, print it once, and enable PasswordAuthentication",
    )
    auth.add_argument(
        "--generic",
        action="store_true",
        help="Build a redistributable IPK with no pubkey, no host key, and no root password override",
    )

    opts = parser.add_argument_group("Build options")
    opts.add_argument(
        "--pregen-host-key",
        action="store_true",
        help="Pre-generate a legacy PEM host key on the build host (personal builds only; default generates on-device)",
    )
    opts.add_argument("--output-dir", default="dist", help="Output directory (default: dist)")
    opts.add_argument(
        "--upstream-dir",
        default=os.path.join(".cache", "upstream"),
        help="Cache directory for upstream Optware IPKs (default: .cache/upstream)",
    )
    opts.add_argument("--pkg-id", default=DEFAULT_PKG_ID, help=f"webOS package ID (default: {DEFAULT_PKG_ID})")
    opts.add_argument("--version", default=DEFAULT_PKG_VER, help=f"Package version (default: {DEFAULT_PKG_VER})")
    opts.add_argument("--vendor", default=DEFAULT_VENDOR, help=f"App vendor (default: {DEFAULT_VENDOR})")
    opts.add_argument("--maintainer", default=DEFAULT_MAINTAINER, help=f"IPK maintainer (default: {DEFAULT_MAINTAINER})")
    opts.add_argument(
        "--no-short-alias",
        action="store_true",
        help="Do not copy the output IPK to <output-dir>/openssh.ipk",
    )
    opts.add_argument("--base-url", default=DEFAULT_BASE_URL, help=argparse.SUPPRESS)
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    pw_modes = sum(
        bool(x)
        for x in (args.password is not None, args.password_prompt, args.password_stdin, args.random_password)
    )
    if pw_modes > 1:
        print(
            "[ERROR] Choose only one of --password, --password-prompt, --password-stdin, or --random-password.",
            file=sys.stderr,
        )
        return 2
    if args.generic and (args.pubkey or pw_modes > 0 or args.pregen_host_key):
        print(
            "[ERROR] --generic cannot be combined with --pubkey, password flags, or --pregen-host-key.",
            file=sys.stderr,
        )
        return 2
    if not (args.pubkey or pw_modes > 0 or args.generic):
        print(
            "ERROR: You must specify an authentication mode.\n\n"
            "Examples:\n"
            "  python3 build.py --pubkey ~/.ssh/id_rsa_webos.pub\n"
            "  python3 build.py --pubkey ~/.ssh/id_rsa_webos.pub --random-password\n"
            "  python3 build.py --generic\n",
            file=sys.stderr,
        )
        return 2

    resolved_password = args.password
    if args.password_prompt:
        pw1 = getpass.getpass("Enter root password: ")
        pw2 = getpass.getpass("Confirm root password: ")
        if pw1 != pw2:
            print("[ERROR] Passwords do not match.", file=sys.stderr)
            return 1
        if not pw1:
            print("[ERROR] Password must not be empty.", file=sys.stderr)
            return 1
        resolved_password = pw1
    elif args.password_stdin:
        line = sys.stdin.readline().rstrip("\r\n")
        if not line:
            print("[ERROR] Empty password received on stdin.", file=sys.stderr)
            return 1
        resolved_password = line

    try:
        out_ipk, gen_pw = build_ipk(
            output_dir=args.output_dir,
            upstream_dir=args.upstream_dir,
            pkg_id=args.pkg_id,
            pkg_ver=args.version,
            vendor=args.vendor,
            maintainer=args.maintainer,
            pubkey_path=args.pubkey,
            password=resolved_password,
            random_password=args.random_password,
            generic=args.generic,
            pregen_host_key=args.pregen_host_key,
            short_alias=not args.no_short_alias,
            base_url=args.base_url,
        )
    except (ValueError, RuntimeError, FileNotFoundError, subprocess.CalledProcessError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    size_kb = os.path.getsize(out_ipk) // 1024
    print(f"[OK] Built standalone OpenSSH IPK: {out_ipk} ({size_kb} KB)")
    if not args.no_short_alias:
        print(f"[INFO] Short alias: {os.path.join(args.output_dir, 'openssh.ipk')}")
    if gen_pw:
        print(f"[INFO] Generated root password (save this now, shown only once): {gen_pw}")
    if args.generic:
        print("[INFO] Generic mode: no SSH key, host private key, or root password hash embedded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
