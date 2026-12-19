# nginx-mtls-sni-proxy

用原版 Nginx 两级 stream 代理任意第三方 HTTPS 网站，客户端到
Nginx 这一段线上只有掩护域名的 SNI，目标 SNI 只出现在外层 TLS
加密之内。认证用 mTLS 每设备证书 + 指纹白名单，没有自研后端
进程、不用改 Nginx 源码——两级中继都是原版 stream 模块。

> **English summary:** Proxy arbitrary third-party HTTPS sites
> through stock Nginx. The target SNI travels inside an outer
> TLS 1.3 tunnel (SNI = your cover domain) authenticated with
> per-device mTLS client certificates and a fingerprint
> allowlist. Stage 1 terminates the outer TLS and routes
> allowlisted devices to stage 2; everyone else lands on the
> cover website. Stage 2 `ssl_preread`s the inner ClientHello
> and passes the inner TLS through untouched to `<SNI>:443`.
> No custom server process, no Nginx patches. A zero-dependency
> Go SOCKS5 client (plus a Python reference client) is included.
> Limitations: TCP 443 with SNI only, no UDP/QUIC, cannot sit
> behind a TLS-terminating CDN or HTTP reverse proxy, and
> TLS-in-TLS traffic patterns remain statistically detectable —
> see the threat model below (Chinese).

```text
应用 ─SOCKS5h─> 本地客户端 ─外层TLS1.3(SNI=掩护域名, 客户端证书)─> Nginx 第一级
  stream listen 443 ssl, ssl_verify_client optional
  map "$ssl_client_verify:$ssl_client_fingerprint" 分流:
    白名单设备 ─> 127.0.0.1:8444 第二级
    其他所有人 ─> 127.0.0.1:8080 掩护网站 (http 后端)
Nginx 第二级 (只绑回环) ssl_preread 读内层 ClientHello 的 SNI
  ─> proxy_pass <内层SNI>:443，内层 TLS 字节原样透传到目标站
```

内层 TLS 是应用到目标站端到端的，Nginx 不改一个字节，目标站证书
校验正常。无证书或证书不在白名单的访客看到的是一个普通网站。

## 仓库结构

| 路径 | 内容 |
|---|---|
| `server/nginx-mtls.conf` | 单域名版：两级 stream + 掩护站 |
| `server/nginx-mtls-multidomain.conf` | 多域名版：443 前门按 SNI 分流，已有站点透传 |
| `server/nginx-mtls-altport.conf` | 备用端口版：第一级监听 8443，已有站点零改动 |
| `server/nftables-egress.example` | 出站 SSRF 防护示例（必做，见安全说明） |
| `client/` | Go 版 SOCKS5 客户端，零依赖（推荐）；`client/proxy/` 为共享核心 |
| `client/tray/` | Windows 托盘版客户端（独立模块，config.json 配置） |
| `client/python/client.py` | Python 版客户端，参考实现，参数相同 |
| `scripts/make-certs.sh` | 私有 CA + 每设备证书生成 |
| `docs/MULTIDOMAIN.md` | 多域名迁移清单与回滚 |
| `tests/test_harness.py` | 本地模拟两级 Nginx 的测试 |

预编译客户端二进制随 GitHub Releases 发布，不进仓库。

## 快速开始

1. 生成 CA 和设备证书（ECDSA P-256，私钥 600，拒绝覆盖已有文件）：

   ```bash
   ./scripts/make-certs.sh ./pki laptop phone
   ```

   脚本会打印可直接粘贴的指纹白名单 map 行。`ca.key` 只在签发时
   需要，妥善保管（最好离线）；设备私钥只放对应设备。

2. 服务器：把 `ca.crt` 装到 `/etc/nginx/mtls/ca.crt`；把
   `server/nginx-mtls.conf` 的 `stream {}` 合并进 `nginx.conf`
   顶层（与 `http {}` 平级，**不要**整文件丢进 `conf.d/` 或
   `sites-enabled/`，Debian 那里是 include 在 `http {}` 内的），
   http server 合并进 `http {}`。替换掩护域名、Let's Encrypt 证书
   路径和指纹占位符。确认 Nginx 带 stream/ssl/preread 模块
   （Debian 装 `libnginx-mod-stream`），然后：

   ```bash
   nginx -t && nginx -s reload
   ```

   两个实测踩过的坑配置里已处理，别删：`map_hash_bucket_size
   128;`（指纹 map 键 48 字符，默认桶大小下 `nginx -t` 直接报
   `could not build map_hash`）；以及 `ssl_client_certificate`
   指向掩护站自己的 fullchain，这样 CertificateRequest 里的
   可接受 CA 名单显示的是普通公共 CA 名、私有 CA 只放在不外发的
   `ssl_trusted_certificate` 里（只给后者时旧版 Nginx 拒绝
   启动，新版则因空名单让浏览器弹证书选择框）。

   配置里的 `resolver 127.0.0.53` 只在 systemd-resolved 环境
   存在；第二级 `proxy_pass` 用变量、运行时才知道目标域名，
   Nginx 不读 `/etc/resolv.conf`，必须把 resolver 改成你服务器
   的系统 nameserver（看 `/etc/resolv.conf`）。

3. 出站防护（必做）：原版 Nginx 无法校验目标域名解析后的 IP，
   公共域名解析到内网/元数据地址时会被直接拨号。按
   `server/nftables-egress.example` 适配 worker uid 后加载，
   先 `nft -c -f` 检查、保留已有 SSH 会话再应用。

4. 客户端（推荐 Go 版预编译二进制，下载即运行；参数与 Python
   版一致，细节见 `client/README.md`）：

   ```bash
   chmod +x mtls-client-linux-amd64
   ./mtls-client-linux-amd64 --server cover.example.com:443 \
       --cert laptop.crt --key laptop.key --pool 4
   # SOCKS5 在 127.0.0.1:1080，应用里用 socks5h（远程解析）
   curl --socks5-hostname 127.0.0.1:1080 https://example.com/ -I
   ```

   Python 版：`python3 client/python/client.py --server ...`。
   Windows 托盘版：下载 `mtls-client-tray-windows-amd64.exe`，
   同目录放 `config.json`（见 `client/tray/README.md`）双击运行，
   无黑窗口，图标绿色=已启用、灰色=已停用；点击图标只弹菜单，启停/看状态/日志/退出都在菜单里，不会误关。

   注意 curl 不要加 `--noproxy "*"`，那会把 SOCKS 一起绕过。
   `--ca-file` 只在本地自签测试时用，生产用系统根校验掩护站
   证书。掩护站只有自签名证书时：Nginx 侧把 `ssl_certificate` /
   `ssl_certificate_key` 和 `ssl_client_certificate` 都指向自签
   证书（SAN 必须含掩护域名），客户端加 `--ca-file cover.crt`
   把该证书作为信任锚；代价是浏览器访客会看到证书警告，掩护
   效果打折，正式部署建议用 Let's Encrypt 等公开 CA。系统级代理（tun2socks 等）下 OS 的联网探测走 80 端口
   明文 HTTP（如 Android 的 `connectivitycheck.gstatic.com`），
   隧道载不了会被拒，OS 可能误报无网络。加
   `--answer-connectivity-checks` 可让客户端对已知探测域名本地
   回罐装成功响应；代价是隧道断了 OS 也以为在线。

5. 吊销设备：删掉 map 里该设备指纹行，`nginx -t && nginx -s reload`。

## 多域名版（服务器已有其他 HTTPS 站点占 443）

单域名版第一级直接占 443。服务器上已有多个域名站点时用
`server/nginx-mtls-multidomain.conf` 代替：stream 前门占 443 按
外层 SNI 分流（`ssl_preread`，不解密），掩护域名去
`127.0.0.1:8443` 的 mTLS 第一级，其他域名和无 SNI 连接原样
透传到 `127.0.0.1:8445` 的原有 http 站点；第二级 `8444` 和
掩护站 `8080` 与单域名版相同。原有站点只需把 `listen 443 ssl`
改成 `listen 127.0.0.1:8445 ssl`，证书、root、location、
HTTP/2 都不变（TLS 透传）；代价是这些站点看到的来源 IP 恒为
`127.0.0.1`。迁移步骤、验证方法和回滚见 `docs/MULTIDOMAIN.md`。

不想动已有站点配置时还有第三种：`server/nginx-mtls-altport.conf`
把第一级挪到 8443 监听，其他域名和掩护站继续用 443 的 http
vhost，零迁移；客户端改 `--server cover.example.com:8443`，
云安全组放行 8443。代价是端口特征明显：只放行 80/443 的网络
连不上，扫端口能发现 8443 在要客户端证书。伪装优先用前门版，
零侵入优先用备用端口版。对比见 `docs/MULTIDOMAIN.md` 末尾。

## 连接池

`--pool N`（默认 0）预建 N 条已完成 mTLS 握手的外层连接，用一条
补一条，`--pool-idle-timeout`（默认 120 秒）淘汰空闲连接。池化
连接在 Nginx 侧已被分流到第二级、`ssl_preread` 正在等内层
ClientHello，所以配置里第二级 `preread_timeout 180s` 和两级
`proxy_timeout` 必须大于池空闲超时。池子越大冷连接延迟越稳，
但一堆长连接挂在掩护域名上本身也是流量特征，个人用 4 条左右
足够。

## 限制

- **只能代理带 SNI 的 TCP 443。** 第二级路由靠内层 SNI，里面
  没有端口号，SOCKS 的目标端口无信道传给 Nginx，配置只能写死
  `:443`；客户端因此主动拒绝非 443。无 SNI、IP 直连不支持；
  第二级 map 对空 SNI、localhost/.local/.internal/.lan/.home 和
  IP 字面 SNI fail-closed 指向丢弃端口。
- **只能 TCP。** UDP ASSOCIATE 被客户端拒绝，浏览器 QUIC 回退
  TCP；DNS 必须走 socks5h 或隧道内 DoH，否则本地 DNS 泄露
  目标域名。
- **不能套 CDN / HTTP 反代。** 任何在前面终止外层 TLS 的东西
  （Cloudflare 橙云、常规 HTTP 反向代理）都会丢掉设备证书认证
  和内层 SNI 路由，掩护域名必须直连源站（CDN 仅 DNS）。四层
  TCP 透传（stream `ssl_preread` 转发、Spectrum 类产品）可以。
  服务器上的其他域名可单独走 CDN。
- Nginx 到目标站那一段内层 SNI 是明文、目标站看到服务器 IP，
  架构固有。Nginx 解析目标域名会向 resolver 暴露，建议本地
  resolver + DoT/DoH 上游。
- 掩护网站丢 HTTP/2（第一级 ALPN 只选 `http/1.1`），且后端
  看到的来源 IP 恒为 `127.0.0.1`。
- 日志隐私：第二级已关 access_log（记了就是访问站点清单）；
  第一级若开日志会记设备指纹，按需取舍。

## 保护边界

被动观察者在客户端到 Nginx 这一段**看不到**目标 SNI，也看不到
CertificateRequest 和客户端证书的内容——外层只开 TLS 1.3，
ServerHello 之后的握手消息都加密。能看到的只有掩护域名 SNI、
服务器 IP、连接时序和加密记录大小。这套方案防的是"按目标 SNI 
明文封锁/记录"和被动内容审查，不防流量分析分类。不要把"SNI 
藏住了"误读成"流量不可识别"。

## 安全说明

- 每设备一张证书 + 指纹白名单，吊销删一行 map 即可；同 CA 但
  不在白名单的证书和无证书访客一样落掩护站。
- `ca.key` 离线保管，设备私钥只放对应设备；仓库和服务器上都
  不要存多余副本。
- 出站 nftables 防护必做（见快速开始第 3 步），否则被攻陷的
  设备证书可借隧道打内网/云元数据地址。
- 本地 SOCKS5 无认证，默认只绑 `127.0.0.1`；改 `--listen` 到
  局域网地址等于局域网设备都能借你的设备证书走隧道。

## 测试

`python3 tests/test_harness.py`（需要 curl 和 openssl）用
Python 模拟两级 Nginx，断言：白名单设备经 SOCKS（带 `--pool 2`
预建池）访问目标站成功且补池正常；外层 SNI 只有掩护域名；
无证书和同 CA 非白名单设备落掩护网站且目标站未被联系；
UDP ASSOCIATE 回 code 7、非 443 回 code 2；`make-certs.sh`
输出 Nginx 格式指纹、私钥 600、拒绝覆盖。测 Go 客户端：
`MTLS_CLIENT_BIN=<二进制路径> python3 tests/test_harness.py`。

开发期还在本地编译的原版 Nginx 1.26.3 上实测过两级配置和
多域名版（仅改端口/路径/域名），含诱饵 CA 名单下 Go 客户端
强制呈现设备证书分流成功。未在 CI 里跑真 Nginx；部署前请在
自己服务器上按快速开始逐项验证，尤其 resolver 可用性。

## License

GPL-3.0，见 [LICENSE](LICENSE)。
