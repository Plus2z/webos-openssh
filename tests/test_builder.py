import base64
import functools
import gzip
import hashlib
import http.client
import http.server
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import build  # noqa: E402
import serve  # noqa: E402


def _make_fake_rsa_pubkey(comment: str = "tester@example") -> str:
    def ssh_string(b: bytes) -> bytes:
        return struct.pack(">I", len(b)) + b

    blob = ssh_string(b"ssh-rsa") + ssh_string(b"\x01\x00\x01") + ssh_string(b"\x00" + b"\xab" * 64)
    return f"ssh-rsa {base64.b64encode(blob).decode('ascii')} {comment}"


def _make_synthetic_upstream_dir(dest_dir: str) -> None:
    """Create minimal synthetic upstream IPKs matching UPSTREAM_PACKAGES filenames."""
    os.makedirs(dest_dir, exist_ok=True)
    files_by_pkg = {
        "mobi.optware.openssh_5.9.1-4_armv7.ipk": [
            ("opt/sbin/sshd", b"FAKE_SSHD", 0o755),
            ("opt/bin/openssh-ssh", b"FAKE_SSH", 0o755),
            ("opt/bin/openssh-scp", b"FAKE_SCP", 0o755),
            ("opt/bin/ssh-keygen", b"FAKE_KEYGEN", 0o755),
            ("opt/etc/openssh/moduli", b"moduli\n", 0o644),
            ("opt/etc/openssh/ssh_config", b"# ssh_config\n", 0o644),
        ],
        "mobi.optware.openssh-sftp-server_5.9.1-1_armv7.ipk": [
            ("opt/libexec/sftp-server", b"FAKE_SFTP", 0o755),
        ],
        "mobi.optware.openssl_0.9.8.1-2_armv7.ipk": [
            ("opt/bin/openssl", b"FAKE_OPENSSL", 0o755),
            ("opt/lib/libcrypto.so.0.9.8", b"FAKE_LIBCRYPTO", 0o755),
            ("opt/lib/libssl.so.0.9.8", b"FAKE_LIBSSL", 0o755),
            ("opt/share/openssl/openssl.cnf", b"# openssl.cnf\n", 0o644),
        ],
        "mobi.optware.zlib_1.2.5-1_armv7.ipk": [
            ("opt/lib/libz.so.1.2.5", b"FAKE_LIBZ", 0o755),
        ],
        "mobi.optware.dropbear_0.52-15_armv7.ipk": [
            ("opt/sbin/dropbearmulti", b"FAKE_DROPBEAR", 0o755),
        ],
    }

    for filename, entries in files_by_pkg.items():
        src_app_id = build.UPSTREAM_PACKAGES[filename][0]
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            ctrl_dir = os.path.join(tmp, "ctrl")
            os.makedirs(data_dir, exist_ok=True)
            os.makedirs(ctrl_dir, exist_ok=True)
            for rel, content, mode in entries:
                fp = os.path.join(data_dir, "usr", "palm", "applications", src_app_id, rel)
                os.makedirs(os.path.dirname(fp), exist_ok=True)
                with open(fp, "wb") as f:
                    f.write(content)
                os.chmod(fp, mode)
            with open(os.path.join(ctrl_dir, "control"), "w", encoding="utf-8") as f:
                f.write(f"Package: {src_app_id}\nVersion: 1.0\nArchitecture: armv7\n")
            deb_bin = os.path.join(tmp, "debian-binary")
            with open(deb_bin, "w", encoding="utf-8") as f:
                f.write("2.0\n")
            ctrl_tar = os.path.join(tmp, "control.tar.gz")
            data_tar = os.path.join(tmp, "data.tar.gz")
            build.create_targz(ctrl_dir, ctrl_tar)
            build.create_targz(data_dir, data_tar)
            build.write_ar_archive(
                os.path.join(dest_dir, filename),
                [
                    ("debian-binary", deb_bin, 0o100644),
                    ("control.tar.gz", ctrl_tar, 0o100644),
                    ("data.tar.gz", data_tar, 0o100644),
                ],
            )


def _gnu_ar_bin():
    """Return path to GNU ar if available (BSD ar on macOS lacks GNU // long-name support)."""
    for candidate in ("gar", "ar"):
        path = shutil.which(candidate)
        if not path:
            continue
        try:
            proc = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=5)
        except OSError:
            continue
        if proc.returncode == 0 and "GNU" in (proc.stdout + proc.stderr):
            return path
    return None


def _inspect_built_ipk(ipk_path: str) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        members = build.extract_ar_members(ipk_path, tmp)
        expected = {"debian-binary", "control.tar.gz", "data.tar.gz", "pmPostInstall.script", "pmPreRemove.script"}
        assert expected.issubset(members.keys()), f"Missing ar members: {expected - set(members.keys())}"

        gnu_ar = _gnu_ar_bin()
        if gnu_ar:
            ar_out = subprocess.check_output([gnu_ar, "t", ipk_path], text=True)
            for name in expected:
                assert name in ar_out.splitlines(), f"System ar missing {name}"

        data_dir = os.path.join(tmp, "data")
        os.makedirs(data_dir, exist_ok=True)
        with tarfile.open(members["data.tar.gz"], "r:gz") as tf:
            for m in tf.getmembers():
                assert not m.issym() and not m.islnk(), f"Forbidden link in data.tar.gz: {m.name}"
                assert m.uid == 0 and m.gid == 0, f"Non-root entry in data.tar.gz: {m.name} ({m.uid}:{m.gid})"
                if m.isdir():
                    assert (m.mode & 0o777) == 0o755, f"Dir mode not 0755: {m.name} ({oct(m.mode)})"
        build.safe_extract_tar(members["data.tar.gz"], data_dir)

        app_dir = os.path.join(data_dir, "usr", "palm", "applications", build.DEFAULT_PKG_ID)
        pkginfo_path = os.path.join(data_dir, "usr", "palm", "packages", build.DEFAULT_PKG_ID, "packageinfo.json")
        with open(os.path.join(app_dir, "bootstrap.sh"), "r", encoding="utf-8") as f:
            bootstrap = f.read()
        with open(os.path.join(app_dir, "index.html"), "r", encoding="utf-8") as f:
            index_html = f.read()
        with open(os.path.join(data_dir, "usr", "palm", "services", f"{build.DEFAULT_PKG_ID}.service", "service.js"), "r", encoding="utf-8") as f:
            service_js = f.read()
        with open(os.path.join(app_dir, "opt", "etc", "openssh", "sshd_config"), "r", encoding="utf-8") as f:
            sshd_config = f.read()
        with open(pkginfo_path, "r", encoding="utf-8") as f:
            pkginfo = json.load(f)
        with open(members["pmPostInstall.script"], "r", encoding="utf-8") as f:
            postinst = f.read()
        with open(members["pmPreRemove.script"], "r", encoding="utf-8") as f:
            prerm = f.read()

        sh_bin = shutil.which("sh")
        if sh_bin:
            subprocess.run([sh_bin, "-n", os.path.join(app_dir, "bootstrap.sh")], check=True)
            subprocess.run([sh_bin, "-n", members["pmPostInstall.script"]], check=True)
            subprocess.run([sh_bin, "-n", members["pmPreRemove.script"]], check=True)

        return {
            "members": set(members.keys()),
            "bootstrap": bootstrap,
            "index_html": index_html,
            "service_js": service_js,
            "sshd_config": sshd_config,
            "pkginfo": pkginfo,
            "postinst": postinst,
            "prerm": prerm,
            "has_host_privkey": os.path.exists(os.path.join(app_dir, "opt", "etc", "openssh", "ssh_host_rsa_key")),
            "has_icon": os.path.isfile(os.path.join(app_dir, "icon.png")),
            "has_sftp_server": os.path.isfile(os.path.join(app_dir, "opt", "libexec", "sftp-server")),
        }


class TestWebOSOpenSSH(unittest.TestCase):
    def test_md5_crypt_vectors(self):
        self.assertEqual(build.md5_crypt("veer", "veer"), "$1$veer$zW229mQJYY07y4S9haPSr0")
        self.assertEqual(build.md5_crypt("password", "12345678"), "$1$12345678$o2n/JiO/h5VviOInWJ4OQ/")

    def test_ar_roundtrip_with_system_ar(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = os.path.join(tmp, "odd.txt")
            b = os.path.join(tmp, "even.txt")
            with open(a, "wb") as f:
                f.write(b"12345")
            with open(b, "wb") as f:
                f.write(b"123456")
            archive = os.path.join(tmp, "test.ar")
            build.write_ar_archive(archive, [("odd.txt", a, 0o100644), ("even.txt", b, 0o100755)])

            out_dir = os.path.join(tmp, "out")
            extracted = build.extract_ar_members(archive, out_dir)
            self.assertEqual(set(extracted.keys()), {"odd.txt", "even.txt"})
            with open(extracted["odd.txt"], "rb") as f:
                self.assertEqual(f.read(), b"12345")
            with open(extracted["even.txt"], "rb") as f:
                self.assertEqual(f.read(), b"123456")

            gnu_ar = _gnu_ar_bin()
            if gnu_ar:
                sys_out = os.path.join(tmp, "sys_out")
                os.makedirs(sys_out)
                listing = subprocess.check_output([gnu_ar, "t", archive], text=True).splitlines()
                self.assertEqual(listing, ["odd.txt", "even.txt"])
                subprocess.run([gnu_ar, "x", archive], cwd=sys_out, check=True)
                with open(os.path.join(sys_out, "odd.txt"), "rb") as f:
                    self.assertEqual(f.read(), b"12345")

    def test_validate_rsa_pubkey(self):
        with tempfile.TemporaryDirectory() as tmp:
            good_key = _make_fake_rsa_pubkey("user@laptop")
            good_path = os.path.join(tmp, "good.pub")
            with open(good_path, "w", encoding="utf-8") as f:
                f.write(f"# comment\n{good_key}\n")
            self.assertEqual(build.validate_rsa_pubkey(good_path), good_key)

            ed_path = os.path.join(tmp, "ed25519.pub")
            with open(ed_path, "w", encoding="utf-8") as f:
                f.write("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData user@laptop\n")
            with self.assertRaisesRegex(ValueError, "ssh-ed25519"):
                build.validate_rsa_pubkey(ed_path)

            multi_path = os.path.join(tmp, "multi.pub")
            with open(multi_path, "w", encoding="utf-8") as f:
                f.write(f"{good_key}\n{good_key}\n")
            with self.assertRaisesRegex(ValueError, "exactly 1"):
                build.validate_rsa_pubkey(multi_path)

            bad_path = os.path.join(tmp, "bad.pub")
            with open(bad_path, "w", encoding="utf-8") as f:
                f.write("not a key\n")
            with self.assertRaises(ValueError):
                build.validate_rsa_pubkey(bad_path)

    def test_sha256_verification_rejects_tampered_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            fp = os.path.join(tmp, "sample.ipk")
            with open(fp, "wb") as f:
                f.write(b"tampered")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                build.verify_upstream_file(fp, "0" * 64)

    def test_no_args_exits_nonzero(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(REPO_ROOT, "build.py")],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("authentication mode", proc.stderr)

    def test_build_pubkey_mode_and_security_invariants(self):
        with tempfile.TemporaryDirectory() as tmp:
            upstream = os.path.join(tmp, "upstream")
            out_dir = os.path.join(tmp, "dist")
            _make_synthetic_upstream_dir(upstream)
            pubkey = _make_fake_rsa_pubkey("howard@test")
            pubkey_path = os.path.join(tmp, "id_rsa.pub")
            with open(pubkey_path, "w", encoding="utf-8") as f:
                f.write(pubkey + "\n")

            out_ipk, gen_pw = build.build_ipk(
                output_dir=out_dir,
                upstream_dir=upstream,
                pubkey_path=pubkey_path,
                skip_verify=True,
            )
            self.assertIsNone(gen_pw)
            self.assertTrue(os.path.isfile(out_ipk))
            self.assertTrue(os.path.isfile(os.path.join(out_dir, "openssh.ipk")))

            info = _inspect_built_ipk(out_ipk)
            self.assertFalse(info["has_host_privkey"])
            self.assertTrue(info["has_icon"])
            self.assertTrue(info["has_sftp_server"])
            self.assertIn(f"{build.DEFAULT_PKG_ID}.service", info["pkginfo"]["services"])
            self.assertIn(f"PUBKEY='{pubkey}'", info["bootstrap"])
            self.assertIn('PASSWORD_AUTH="no"', info["bootstrap"])
            self.assertNotIn("zW229mQJYY07y4S9haPSr0", info["bootstrap"])
            self.assertNotIn("PermitEmptyPasswords yes", info["bootstrap"])
            self.assertIn("PermitEmptyPasswords no", info["bootstrap"])
            self.assertIn("PasswordAuthentication no", info["sshd_config"])
            self.assertIn("PermitEmptyPasswords no", info["sshd_config"])
            self.assertIn("PalmSystem.stageReady", info["index_html"])
            self.assertNotRegex(info["index_html"], r"\b192\.168\.\d+\.\d+\b")
            self.assertNotIn("window.eval", info["index_html"])
            self.assertIn("status.json", info["index_html"])
            self.assertIn("iptables -D INPUT -p tcp --dport", info["prerm"])
            self.assertIn('/var/palm/ls2/roles/pub/${SVC_ID}.json', info["bootstrap"])
            self.assertIn('/var/palm/ls2/roles/prv/${SVC_ID}.json', info["bootstrap"])
            self.assertIn('"inbound": ["*"]', info["bootstrap"])
            self.assertIn('"outbound": ["com.palm.activitymanager"]', info["bootstrap"])
            self.assertNotIn('"outbound": ["*"]', info["bootstrap"])
            self.assertIn('/var/palm/ls2/roles/pub/${APPID}.service.json', info["prerm"])
            self.assertIn('/var/palm/ls2/roles/prv/${APPID}.service.json', info["prerm"])
            self.assertIn("/media/internal/openssh-status.txt", info["service_js"])
            self.assertIn('DB_EXTRA="-s"', info["bootstrap"])
            self.assertIn('"$RT/sbin/dropbear" -E $DB_EXTRA', info["bootstrap"])
            self.assertIn("(umask 077;", info["bootstrap"])

    def test_build_random_password_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            upstream = os.path.join(tmp, "upstream")
            out_dir = os.path.join(tmp, "dist")
            _make_synthetic_upstream_dir(upstream)

            out_ipk, gen_pw = build.build_ipk(
                output_dir=out_dir,
                upstream_dir=upstream,
                random_password=True,
                skip_verify=True,
            )
            self.assertIsNotNone(gen_pw)
            self.assertEqual(len(gen_pw), 14)
            info = _inspect_built_ipk(out_ipk)
            self.assertIn('PASSWORD_AUTH="yes"', info["bootstrap"])
            self.assertIn("PasswordAuthentication yes", info["sshd_config"])
            self.assertIn("PermitEmptyPasswords no", info["sshd_config"])
            self.assertIn("ROOT_PW_HASH='$1$", info["bootstrap"])
            self.assertNotIn("zW229mQJYY07y4S9haPSr0", info["bootstrap"])

    def test_build_generic_mode_and_conflicts(self):
        with tempfile.TemporaryDirectory() as tmp:
            upstream = os.path.join(tmp, "upstream")
            out_dir = os.path.join(tmp, "dist")
            _make_synthetic_upstream_dir(upstream)

            with self.assertRaises(ValueError):
                build.build_ipk(
                    output_dir=out_dir,
                    upstream_dir=upstream,
                    generic=True,
                    pregen_host_key=True,
                    skip_verify=True,
                )

            out_ipk, gen_pw = build.build_ipk(
                output_dir=out_dir,
                upstream_dir=upstream,
                generic=True,
                skip_verify=True,
            )
            self.assertIsNone(gen_pw)
            info = _inspect_built_ipk(out_ipk)
            self.assertFalse(info["has_host_privkey"])
            self.assertIn("PUBKEY=''", info["bootstrap"])
            self.assertIn("ROOT_PW_HASH=''", info["bootstrap"])
            self.assertIn("PermitEmptyPasswords no", info["bootstrap"])
            self.assertIn("PermitEmptyPasswords no", info["sshd_config"])

    def test_serve_generate_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            upstream = os.path.join(tmp, "upstream")
            out_dir = os.path.join(tmp, "dist")
            _make_synthetic_upstream_dir(upstream)
            out_ipk, _ = build.build_ipk(
                output_dir=out_dir,
                upstream_dir=upstream,
                generic=True,
                skip_verify=True,
            )
            entries = serve.generate_feed(out_dir)
            self.assertEqual(len(entries), 1)

            with open(os.path.join(out_dir, "Packages"), "r", encoding="utf-8") as f:
                pkgs_text = f.read()
            self.assertIn(f"Package: {build.DEFAULT_PKG_ID}", pkgs_text)
            self.assertIn(f"Filename: {os.path.basename(out_ipk)}", pkgs_text)
            with open(out_ipk, "rb") as f:
                expected_md5 = hashlib.md5(f.read()).hexdigest()
            self.assertIn(f"MD5Sum: {expected_md5}", pkgs_text)

            with gzip.open(os.path.join(out_dir, "Packages.gz"), "rb") as gf:
                self.assertEqual(gf.read().decode("utf-8"), pkgs_text)

            with open(os.path.join(out_dir, "index.html"), "r", encoding="utf-8") as f:
                index_html = f.read()
            self.assertIn(os.path.basename(out_ipk), index_html)
            self.assertIn("/openssh.ipk", index_html)
            self.assertNotIn("preware.ipk", index_html)

    def test_validate_pkg_id_and_version(self):
        self.assertEqual(build.validate_pkg_id("io.github.plus2z.openssh"), "io.github.plus2z.openssh")
        for bad in ("", "bad;id", "a/b", "foo bar", "../evil", "pkg$(id)"):
            with self.assertRaises(ValueError):
                build.validate_pkg_id(bad)
        for bad_ver in ("", "1.0;rm", "1.0/2", "1.0 beta"):
            with self.assertRaises(ValueError):
                build.validate_pkg_version(bad_ver)

    def test_password_stdin_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            upstream = os.path.join(tmp, "upstream")
            out_dir = os.path.join(tmp, "dist")
            _make_synthetic_upstream_dir(upstream)
            # Invoke build_ipk directly via patched verify? Easier: test main() error paths and CLI stdin parsing
            proc = subprocess.run(
                [sys.executable, os.path.join(REPO_ROOT, "build.py"), "--password-stdin", "--password", "x"],
                input="secretpass\n",
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2)
            proc_empty = subprocess.run(
                [sys.executable, os.path.join(REPO_ROOT, "build.py"), "--password-stdin"],
                input="\n",
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_empty.returncode, 1)
            self.assertIn("Empty password", proc_empty.stderr)

    def test_serve_http_allowlist(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Populate both allowed and disallowed files
            for name, content in (
                ("index.html", b"<html>ok</html>"),
                ("Packages", b"Package: test\n"),
                ("Packages.gz", b"\x1f\x8b\x08\x00"),
                ("openssh.ipk", b"IPK_DATA"),
                ("id_rsa", b"SECRET_KEY"),
                ("notes.txt", b"PRIVATE"),
            ):
                with open(os.path.join(tmp, name), "wb") as f:
                    f.write(content)
            sub_dir = os.path.join(tmp, "sub")
            os.makedirs(sub_dir)
            with open(os.path.join(sub_dir, "nested.ipk"), "wb") as f:
                f.write(b"NESTED")

            class QuietHandler(serve.FeedHTTPRequestHandler):
                def log_message(self, format, *args):  # noqa: A002
                    pass

            handler = functools.partial(QuietHandler, directory=tmp)
            httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
            port = httpd.server_address[1]
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                def status_for(path: str) -> int:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    try:
                        conn.request("GET", path)
                        resp = conn.getresponse()
                        resp.read()
                        return resp.status
                    finally:
                        conn.close()

                for allowed in ("/", "/index.html", "/Packages", "/Packages.gz", "/openssh.ipk"):
                    self.assertEqual(status_for(allowed), 200, f"Expected 200 for {allowed}")
                for blocked in ("/id_rsa", "/notes.txt", "/../build.py", "/sub/nested.ipk", "/%2e%2e/build.py", "/.hidden.ipk"):
                    self.assertEqual(status_for(blocked), 404, f"Expected 404 for {blocked}")
            finally:
                httpd.shutdown()
                httpd.server_close()
                thread.join(timeout=5)

    def test_connect_sh_dry_run(self):
        script = os.path.join(REPO_ROOT, "connect.sh")
        subprocess.run(["bash", "-n", script], check=True)

        ssh_out = subprocess.check_output(
            ["bash", script, "--dry-run", "ssh", "root@192.0.2.10"], text=True
        )
        self.assertIn("KexAlgorithms=diffie-hellman-group1-sha1,diffie-hellman-group14-sha1", ssh_out)
        self.assertNotIn("KexAlgorithms=+", ssh_out)
        self.assertNotIn("HostKeyAlgorithms=+", ssh_out)
        self.assertIn("MACs=hmac-sha1,hmac-sha1-96", ssh_out)

        put_out = subprocess.check_output(
            ["bash", script, "--dry-run", "put", "root@192.0.2.10", "README.md", "/tmp/"], text=True
        )
        self.assertIn("scp -O", put_out)

        get_out = subprocess.check_output(
            ["bash", script, "--dry-run", "get", "root@192.0.2.10", "/tmp/a.txt", "."], text=True
        )
        self.assertIn("scp -O", get_out)

        sftp_out = subprocess.check_output(
            ["bash", script, "--dry-run", "sftp", "root@192.0.2.10"], text=True
        )
        self.assertIn("sftp -P 22", sftp_out)

    @unittest.skipUnless(
        os.environ.get("WEBOS_UPSTREAM_DIR") and os.path.isdir(os.environ.get("WEBOS_UPSTREAM_DIR", "")),
        "Set WEBOS_UPSTREAM_DIR to test against real verified upstream Optware IPKs",
    )
    def test_real_upstream_integration_build(self):
        upstream = os.environ["WEBOS_UPSTREAM_DIR"]
        with tempfile.TemporaryDirectory() as tmp:
            out_ipk, _ = build.build_ipk(
                output_dir=tmp,
                upstream_dir=upstream,
                generic=True,
                skip_verify=False,
            )
            info = _inspect_built_ipk(out_ipk)
            self.assertFalse(info["has_host_privkey"])
            self.assertTrue(info["has_sftp_server"])
            self.assertGreater(os.path.getsize(out_ipk), 1_000_000)


if __name__ == "__main__":
    unittest.main()
