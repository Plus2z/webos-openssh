#!/usr/bin/env python3
"""Cross-platform LAN HTTP installer & Preware feed server for webOS IPK packages.

Uses only the Python 3.8+ standard library. Scans the target directory for *.ipk
files, generates Packages, Packages.gz, and a mobile-friendly index.html listing
only the packages actually present, and optionally serves them over HTTP.
"""

import argparse
import functools
import gzip
import hashlib
import html
import http.server
import os
import socket
import sys
import tempfile
import urllib.parse
from typing import Dict, List, Optional

from build import extract_ar_members, safe_extract_tar


class FeedHTTPRequestHandler(http.server.SimpleHTTPRequestHandler):
    """HTTP handler restricted strictly to the generated feed index and top-level *.ipk files."""

    _STATIC_ALLOWLIST = {"/", "/index.html", "/Packages", "/Packages.gz"}

    @classmethod
    def _is_allowed_path(cls, raw_path: str) -> bool:
        path = urllib.parse.unquote(urllib.parse.urlsplit(raw_path).path)
        if path in cls._STATIC_ALLOWLIST:
            return True
        if not path.startswith("/") or "\\" in path or ".." in path:
            return False
        name = path[1:]
        if "/" in name or not name or name.startswith("."):
            return False
        return name.endswith(".ipk")

    def do_GET(self) -> None:
        if not self._is_allowed_path(self.path):
            self.send_error(404, "Not Found")
            return
        super().do_GET()

    def do_HEAD(self) -> None:
        if not self._is_allowed_path(self.path):
            self.send_error(404, "Not Found")
            return
        super().do_HEAD()

    def list_directory(self, path):  # noqa: ARG002
        self.send_error(403, "Forbidden")
        return None

    def address_string(self) -> str:
        # Avoid slow reverse DNS lookups in HTTP logging (notably on macOS).
        return self.client_address[0]


def detect_lan_ip() -> str:
    """Best-effort cross-platform LAN IP detection without external tools."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    return "127.0.0.1"


def read_ipk_control_fields(ipk_path: str) -> Dict[str, str]:
    """Extract control metadata fields from an .ipk archive."""
    fields: Dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="ipk_meta_") as tmp:
        members = extract_ar_members(ipk_path, tmp)
        if "control.tar.gz" not in members:
            return fields
        ctrl_dir = os.path.join(tmp, "ctrl")
        os.makedirs(ctrl_dir, exist_ok=True)
        safe_extract_tar(members["control.tar.gz"], ctrl_dir)
        ctrl_file = os.path.join(ctrl_dir, "control")
        if not os.path.isfile(ctrl_file):
            return fields
        with open(ctrl_file, "r", encoding="utf-8", errors="replace") as f:
            last_key: Optional[str] = None
            for raw_line in f:
                line = raw_line.rstrip("\r\n")
                if not line:
                    continue
                if line[0] in (" ", "\t") and last_key:
                    fields[last_key] += "\n" + line
                elif ":" in line:
                    key, val = line.split(":", 1)
                    last_key = key.strip()
                    fields[last_key] = val.strip()
    return fields


def md5_file(path: str) -> str:
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_feed(pkg_dir: str) -> List[Dict[str, str]]:
    """Generate Packages, Packages.gz, and index.html for *.ipk files in pkg_dir."""
    if not os.path.isdir(pkg_dir):
        raise FileNotFoundError(f"Package directory not found: {pkg_dir}")

    ipk_files = sorted(
        fn for fn in os.listdir(pkg_dir)
        if fn.endswith(".ipk") and os.path.isfile(os.path.join(pkg_dir, fn))
    )

    # Exclude short alias openssh.ipk from duplicate feed entries if a full filename exists.
    non_alias = [fn for fn in ipk_files if fn != "openssh.ipk"]
    feed_files = non_alias if non_alias else ipk_files
    has_short_alias = "openssh.ipk" in ipk_files and "openssh.ipk" not in feed_files

    entries: List[Dict[str, str]] = []
    stanzas: List[str] = []

    for fname in feed_files:
        fpath = os.path.join(pkg_dir, fname)
        meta = read_ipk_control_fields(fpath)
        size = str(os.path.getsize(fpath))
        md5 = md5_file(fpath)

        pkg_id = meta.get("Package", os.path.splitext(fname)[0])
        version = meta.get("Version", "0.0.0")
        arch = meta.get("Architecture", "armv7")
        maintainer = meta.get("Maintainer", "Unknown")
        desc = meta.get("Description", fname)
        section = meta.get("Section", "Utilities")
        priority = meta.get("Priority", "optional")
        source = meta.get("Source", "")

        lines = [
            f"Package: {pkg_id}",
            f"Version: {version}",
            f"Architecture: {arch}",
            f"Maintainer: {maintainer}",
            f"Filename: {fname}",
            f"Size: {size}",
            f"MD5Sum: {md5}",
            f"Description: {desc}",
            f"Section: {section}",
            f"Priority: {priority}",
        ]
        if source:
            lines.append(f"Source: {source}")
        stanzas.append("\n".join(lines) + "\n")

        entries.append(
            {
                "filename": fname,
                "package": pkg_id,
                "version": version,
                "description": desc,
                "size_kb": str(max(1, int(size) // 1024)),
            }
        )

    packages_text = "\n".join(stanzas)
    if packages_text and not packages_text.endswith("\n\n"):
        packages_text += "\n"

    with open(os.path.join(pkg_dir, "Packages"), "w", encoding="utf-8", newline="\n") as f:
        f.write(packages_text)
    with gzip.open(os.path.join(pkg_dir, "Packages.gz"), "wb") as gf:
        gf.write(packages_text.encode("utf-8"))

    cards: List[str] = []
    for item in entries:
        fn_esc = html.escape(item["filename"])
        pkg_esc = html.escape(item["package"])
        ver_esc = html.escape(item["version"])
        desc_esc = html.escape(item["description"])
        short_btn = ""
        if has_short_alias and "openssh" in item["package"].lower():
            short_btn = '\n  <a class="btn btn-sec" href="/openssh.ipk">Download openssh.ipk (Short URL)</a>'
        cards.append(
            '<div class="card">\n'
            f"  <h2>{pkg_esc} ({ver_esc})</h2>\n"
            f"  <p>{desc_esc} &middot; {item['size_kb']} KB</p>\n"
            f'  <a class="btn" href="/{fn_esc}">Download {fn_esc}</a>{short_btn}\n'
            "</div>"
        )

    if not cards:
        cards.append(
            '<div class="card">\n'
            "  <h2>No IPK packages found</h2>\n"
            "  <p>Run <code>python3 build.py ...</code> first to build an OpenSSH IPK.</p>\n"
            "</div>"
        )

    index_html = (
        "<!DOCTYPE html>\n"
        "<html>\n"
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1.0">\n'
        "<title>webOS OpenSSH Installer</title>\n"
        "<style>\n"
        "body { font-family: Prelude, sans-serif; background: #1e1e2e; color: #cdd6f4; padding: 14px; margin: 0; }\n"
        ".card { background: #313244; border-radius: 10px; padding: 14px; margin-bottom: 12px; }\n"
        "h2 { margin: 0 0 8px 0; color: #89b4fa; font-size: 18px; word-break: break-all; }\n"
        "p { margin: 6px 0; font-size: 13px; line-height: 1.4; }\n"
        "a.btn { display: block; background: #89b4fa; color: #11111b; text-align: center; padding: 10px;\n"
        "        border-radius: 8px; text-decoration: none; font-weight: bold; margin-top: 8px; font-size: 14px; }\n"
        "a.btn-sec { background: #a6e3a1; }\n"
        "code { background: #181825; padding: 2px 5px; border-radius: 4px; font-size: 12px; }\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        + "\n".join(cards)
        + "\n</body>\n</html>\n"
    )
    with open(os.path.join(pkg_dir, "index.html"), "w", encoding="utf-8", newline="\n") as f:
        f.write(index_html)

    return entries


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate Preware feed index and serve webOS IPK packages over LAN HTTP."
    )
    parser.add_argument("--dir", default="dist", help="Directory containing .ipk files (default: dist)")
    parser.add_argument("--port", type=int, default=8082, help="HTTP listen port (default: 8082)")
    parser.add_argument("--bind", default="0.0.0.0", help="HTTP bind address (default: 0.0.0.0)")
    parser.add_argument(
        "--generate-only",
        action="store_true",
        help="Only generate Packages, Packages.gz, and index.html without starting HTTP server",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    try:
        entries = generate_feed(args.dir)
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    print(f"[OK] Generated Packages, Packages.gz, and index.html in {args.dir} ({len(entries)} package(s)).")
    if args.generate_only:
        return 0

    host_ip = detect_lan_ip()
    print("=" * 68)
    print(f"Serving webOS IPK packages on {args.bind}:{args.port}")
    print(f"  Portal URL (webOS browser):  http://{host_ip}:{args.port}/")
    if os.path.isfile(os.path.join(args.dir, "openssh.ipk")):
        print(f"  Short IPK URL:               http://{host_ip}:{args.port}/openssh.ipk")
    print(f"  Preware custom feed URL:     http://{host_ip}:{args.port}")
    print("=" * 68)
    print("Press Ctrl+C to stop.")

    handler = functools.partial(FeedHTTPRequestHandler, directory=args.dir)
    httpd = http.server.ThreadingHTTPServer((args.bind, args.port), handler)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[INFO] Stopped.")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
