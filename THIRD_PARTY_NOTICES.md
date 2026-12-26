# Third-Party Notices

This repository contains **no** third-party binaries. When you run `build.py`, it downloads the unmodified ARMv7 Optware `.ipk` archives listed below on demand from webOS Archive (`http://stacks.webosarchive.org/feeds/ipkg.preware.net/optware/armv7/`), verifies their SHA-256 digests, and repackages them together with the scripts and UI templates from this repository.

| Package Archive | Upstream Component | SHA-256 | Size (bytes) | Upstream License |
| --- | --- | --- | ---: | --- |
| `mobi.optware.openssh_5.9.1-4_armv7.ipk` | OpenSSH 5.9p1 | `288197d8667c2857500a6069b257bb758ff24f27003f5110485f44a32cdd050a` | 909726 | BSD-style (OpenSSH) |
| `mobi.optware.openssh-sftp-server_5.9.1-1_armv7.ipk` | OpenSSH 5.9p1 SFTP server | `96effc9af391c992bdf2904f25ff76e5cf41cf6c0f9f5192a2642ef9572a20f1` | 35630 | BSD-style (OpenSSH) |
| `mobi.optware.openssl_0.9.8.1-2_armv7.ipk` | OpenSSL 0.9.8 | `02e3c7e5d25a8d0b02d73bae155314a4730b8b3e730fe30c7ea0de669f4a0bb0` | 858776 | OpenSSL / SSLeay dual license |
| `mobi.optware.zlib_1.2.5-1_armv7.ipk` | zlib 1.2.5 | `3d4b5b2da48318905367e8972399de449886f09b92a4766150fe55f8a2bab88e` | 55822 | zlib license |
| `mobi.optware.dropbear_0.52-15_armv7.ipk` | Dropbear 0.52 | `25d23c3a6a85d45ec4ebb42b431ce43560da948c86d892e2657aa110b631f0f5` | 108180 | MIT license |

If you redistribute a compiled `.ipk` (for example built with `--generic`), you are responsible for complying with the upstream license terms above—in particular OpenSSL 0.9.8's advertising clauses and OpenSSH's copyright notices.

## Upstream Security Warning

OpenSSH 5.9p1, OpenSSL 0.9.8, zlib 1.2.5, and Dropbear 0.52 are legacy binaries compiled for end-of-life ARMv7 webOS 2.x/3.x devices. They contain known unpatched vulnerabilities and **must only be used on trusted local networks**, never exposed to the public internet.
