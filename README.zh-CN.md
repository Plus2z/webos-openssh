# webos-openssh

[English](README.md)

零依赖的 **HP/Palm webOS 2.x/3.x（ARMv7）独立整合版 OpenSSH 5.9p1 `.ipk` 构建器**，适用于 HP Veer、Pre 2、Pre 3、TouchPad 等经典设备。配套跨平台局域网发包服务与兼容 **OpenSSH 10+** 的客户端连接脚本。

> **安全提示：** 上游二进制（OpenSSH 5.9p1、OpenSSL 0.9.8、zlib 1.2.5、Dropbear 0.52）面向已停止维护的老旧 ARMv7 设备，存在已知历史漏洞，**仅限在受信任的局域网内使用**，切勿将 22/222 端口暴露到公网。

## 项目特性

- **单包零依赖整合**：将 OpenSSH 5.9p1（`sshd`、`ssh`、`scp`、`sftp`、`ssh-keygen`）、`sftp-server`、OpenSSL 0.9.8、zlib 1.2.5 与 Dropbear 0.52 兜底服务打包为单个 `.ipk`，无需配置 Optware 源。
- **兼容 webOS FAT32 `/media/cryptofs`**：`data.tar.gz` 内不包含任何符号链接；运行时自动检测 `/opt` 是否为 POSIX 文件系统（是则直接复用，避免破坏已有 Optware 环境），否则迁移到 ext3 `/var/opt` 并修正权限。
- **每台设备独立主机密钥**：默认不在构建包内预置主机私钥，首次在设备上启动时由 OpenSSH 5.9p1 自带的 `ssh-keygen` 生成独立的旧版 PEM 格式 2048 位 RSA 主机密钥。
- **机端桌面控制卡片**：提供 Start/Restart、Stop、Refresh 按钮与实时 Wi-Fi IP、22/222 端口状态；通过 Node/Luna 服务与 Upstart 守护协同工作。
- **现代 OpenSSH 10+ 开箱直连**：`connect.sh` 使用精确算法列表（不带 `+` 前缀），防止 `SSH2_MSG_KEXINIT` 超过 1500 字节导致 Dropbear 0.52 断开；动态探测 `ssh-dss`（OpenSSH 10.0 已移除）；SCP 自动传入 `-O`。
- **纯 Python 标准库、跨平台零依赖**：`build.py` 与 `serve.py` 仅依赖 Python 3.8+ 标准库（纯 Python 实现 `ar`、`tarfile` 与 `$1$` MD5-crypt），支持 Linux、macOS 和 Windows。

## 环境要求

- Python 3.8+（无需 `pip install` 任何第三方包）
- `ssh-keygen`（用于生成 RSA 公钥；OpenSSH 5.9p1 **不支持** `ssh-ed25519`）
- 可选：Bash（`connect.sh` 兼容 Linux Bash 5 与 macOS 默认 Bash 3.2）

## 快速开始

### 1. 生成兼容的 RSA 密钥（如已有可跳过）

OpenSSH 5.9p1 早于 Ed25519 时代，请生成一个专用的 RSA 密钥对：

```bash
ssh-keygen -t rsa -b 2048 -f ~/.ssh/id_rsa_webos
```

### 2. 构建独立 `.ipk`

`build.py` 会按需从 webOS Archive 下载 5 个未修改的上游 Optware ARMv7 `.ipk` 文件，强制校验 SHA-256，并在 `dist/` 下生成 `io.github.plus2z.openssh_5.9.9_armv7.ipk` 及短名副本 `openssh.ipk`。

**仅公钥登录（推荐）：**

```bash
python3 build.py --pubkey ~/.ssh/id_rsa_webos.pub
```

**公钥 + 随机 root 密码：**

```bash
python3 build.py --pubkey ~/.ssh/id_rsa_webos.pub --random-password
```

**仅密码登录：**

```bash
python3 build.py --random-password
# 推荐（避免密码留在终端历史或进程列表中）：
python3 build.py --password-prompt
# 或从 stdin 读取：
printf '%s\n' 'your-strong-password' | python3 build.py --password-stdin
```

**通用可分发包**（不嵌入公钥、不嵌入主机私钥、不覆盖 root 密码哈希）：

```bash
python3 build.py --generic
```

> 使用 `--pubkey` 时，默认关闭 `PasswordAuthentication`；若设备上 `root` 密码为空或锁定，会写入一个随机不可猜的 MD5-crypt 哈希以兼容 Dropbear 公钥认证。`PermitEmptyPasswords` 始终为 `no`。

### 3. 通过 Wi-Fi 无线安装

启动局域网 HTTP 安装门户与 Preware 自定义源服务：

```bash
python3 serve.py --dir dist --port 8082
```

在手机 webOS 浏览器打开终端打印的地址（如 `http://<host-ip>:8082/`），点击 **Download openssh.ipk** 安装（也可将该地址添加为 Preware 软件源）。安装完成后在桌面打开 **OpenSSH** 应用即可查看运行状态。

包内同时包含 `pmPostInstall.script` 和 `pmPreRemove.script`，也支持通过 USB 使用 WebOS Quick Install 安装。

### 4. 从现代电脑连接

```bash
# 交互式 Shell
./connect.sh -i ~/.ssh/id_rsa_webos ssh root@<device-ip>

# 执行单条命令
./connect.sh -i ~/.ssh/id_rsa_webos ssh root@<device-ip> uname -a

# 使用传统 SCP (-O) 上传/下载文件
./connect.sh -i ~/.ssh/id_rsa_webos put root@<device-ip> ./local.txt /media/internal/
./connect.sh -i ~/.ssh/id_rsa_webos get root@<device-ip> /media/internal/local.txt ./

# SFTP（使用内置 sftp-server）
./connect.sh -i ~/.ssh/id_rsa_webos sftp root@<device-ip>
```

设备同时监听 `22` 与 `222` 端口（可通过 `-p 222` 指定）。

## 安全设计说明

- **绝不静默读写 `~/.ssh`**：`build.py` 必须显式指定认证模式，不会自动读取或创建 `~/.ssh/id_rsa`。
- **无硬编码弱密码**：彻底移除 `PermitEmptyPasswords yes` 和任何默认密码（如 `veer`）。
- **无共享主机私钥**：默认不在包内预置主机私钥，避免公开分发包共享同一把私钥。
- **上游包完整性校验**：所有下载或缓存的上游 `.ipk` 在解包前都会校验 SHA-256 摘要。
- **优雅启停与完整卸载**：重启时优先按 PID 终止主进程避免误杀当前 SSH 会话；卸载脚本 `prerm` 会清理 `iptables` 规则、Upstart 任务、LS2 服务文件以及日志/状态文件。

## 常见问题

- **`Unsupported key type 'ssh-ed25519'`**：OpenSSH 5.9p1 仅支持 `ssh-rsa`，请用 `ssh-keygen -t rsa -b 2048 -f ~/.ssh/id_rsa_webos` 生成专用密钥。
- **连接 Dropbear 0.52 时卡死或被重置**：不要在 `~/.ssh/config` 中使用 `+diffie-hellman-...`。OpenSSH 10+ 中 `+` 会追加后量子算法，导致 `SSH2_MSG_KEXINIT` 超过 1500 字节。请直接使用 `./connect.sh`。
- **手机无法访问 `http://<host-ip>:8082/`**：请检查宿主机防火墙是否放行 TCP `8082` 端口，若开启了 VPN/TUN 代理，请将局域网网段设为直连绕过。
- **机端日志位置**：`/media/internal/openssh-bootstrap.log` 与 `/media/internal/openssh-status.txt`。

## 运行测试

```bash
python3 -m unittest discover -s tests -v
bash -n connect.sh
```

如需同时针对真实上游包缓存目录执行集成测试：

```bash
WEBOS_UPSTREAM_DIR=.cache/upstream python3 -m unittest discover -s tests -v
```

## 开源协议

本仓库的脚本与模板采用 [MIT 协议](LICENSE)。`build.py` 运行时下载的上游 ARMv7 二进制遵循各自原协议，详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
