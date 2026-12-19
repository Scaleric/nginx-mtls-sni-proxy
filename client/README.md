# mtls-client（Go 版，推荐）

`python/client.py` 的 Go 重写，零第三方依赖，参数和行为与
Python 版完全一致（代理核心在 `proxy/` 包，与 Windows 托盘版
`tray/` 共用）。预编译静态二进制（CGO 关闭）随 GitHub Releases 发布，
下载对应平台文件、放上设备证书即可直接运行，不需要装任何运行时：

| 文件 | 平台 |
|---|---|
| `mtls-client-linux-amd64` | Linux x86_64 |
| `mtls-client-linux-arm64` | Linux ARM64（树莓派、ARM 服务器） |
| `mtls-client-windows-amd64.exe` | Windows x86_64（命令行） |
| `mtls-client-tray-windows-amd64.exe` | Windows x86_64（托盘版，见 `tray/README.md`） |
| `mtls-client-darwin-arm64` | macOS Apple Silicon |

校验完整性：下载 Release 里的 `SHA256SUMS` 后 `sha256sum -c SHA256SUMS`。

运行（Linux/macOS 先 `chmod +x`；macOS 首次运行可能被 Gatekeeper
拦，右键打开或 `xattr -d com.apple.quarantine <文件>`）：

```bash
./mtls-client-linux-amd64 --server cover.example.com:443 \
    --cert laptop.crt --key laptop.key --pool 4
# SOCKS5 在 127.0.0.1:1080，应用里用 socks5h（远程解析）
curl --socks5-hostname 127.0.0.1:1080 https://example.com/ -I
```

Windows：

```powershell
.\mtls-client-windows-amd64.exe --server cover.example.com:443 `
    --cert laptop.crt --key laptop.key --pool 4
```

参数与 Python 版相同：`--listen`（默认 `127.0.0.1:1080`）、
`--server`（必填）、`--sni`、`--cert`/`--key`（必填）、
`--ca-file`、`--pool`、`--pool-idle-timeout`、
`--answer-connectivity-checks`，另有 `--version`。单横线写法
（`-server`）同样接受。

从源码构建（需要 Go ≥1.23，无第三方依赖）：

```bash
make            # 交叉编译五平台（含 Windows 托盘版）到 dist/ 并生成 SHA256SUMS
make VERSION=1.0.1
make dist/mtls-client-tray-windows-amd64.exe  # 只编托盘版
```

实现要点：外层 TLS 1.3 only、ALPN offer `h2,http/1.1`；
`GetClientCertificate` 回调强制呈现设备证书——服务端
CertificateRequest 的可接受 CA 名单是掩护站 fullchain（诱饵），
不含私有 CA，Go 默认选择逻辑会跳过证书，必须强制返回（已用真
Nginx 两级 stream 实测分流成功）。连接池死连接判断用 2ms 读
截止时间做 1 字节探测：TLS 1.3 session ticket 由 crypto/tls
内部消费、表现为超时（活）；EOF/alert/真实应用数据判定为死并
丢弃，不会误杀带 ticket 的池连接，也不会吞应用数据（取用前
本无应用数据）。relay 用 `io.CopyBuffer` + 缓冲池，半关闭经
`CloseWrite` 传播。
