# 多域名迁移清单：已有多个 HTTPS 站点时接入 mTLS SNI 隧道

适用场景：服务器原有 Nginx 多个域名站点占 443，要再加掩护域名
（mTLS 隧道入口），又不想动其他站点的证书和内容。原理和单域名版
相同（见 README），区别只在 443 前面多一层 stream 前门按外层 SNI
分流：掩护域名去 mTLS 第一级，其他域名原样透传到原有站点。

```text
443 stream 前门 (ssl_preread 看外层 SNI，不解密)
  cover.example.com ─> 127.0.0.1:8443 第一级 (mTLS 终止)
                          白名单设备 ─> 127.0.0.1:8444 第二级 ─> 目标站:443
                          其他人     ─> 127.0.0.1:8080 掩护网站
  其他域名/无 SNI    ─> 127.0.0.1:8445 原有 http 站点 (TLS 透传)
```

下文域名/IP 都是占位符，替换成自己的：掩护域名
`cover.example.com`、其他站点 `other.example.com` 等、服务器公网
IP `<SERVER_IP>`。配置模板是同目录的
`server/nginx-mtls-multidomain.conf`，注释里有每处改动的理由，先通读一遍。

## 0. 前提

- Nginx 带 stream/ssl/preread 模块（Debian 装
  `libnginx-mod-stream`），`nginx -V` 里能看到
  `--with-stream_ssl_preread_module` 或对应动态模块已加载。
- 私有 CA 和设备证书已按 README 生成，`ca.crt` 装到
  `/etc/nginx/mtls/ca.crt`，设备指纹 map 行已拿到。
- 掩护域名证书已就绪（如 Let's Encrypt），且 DNS 已指向本机。
- 掩护域名如果带别名（如 `www.cover.example.com`），先决定它去
  哪：去掩护站就在前门 map 里加一行且证书要覆盖该名；不加则它
  落到 8445 的其他站点，需要那边有对应 vhost，否则拿到
  default_server 的证书（域名不匹配）。别留着不管。

## 1. 备份

```bash
sudo cp -a /etc/nginx /etc/nginx.bak.$(date +%Y%m%d%H%M%S)
ls -d /etc/nginx.bak.*
```

回滚就靠这份备份，确认它存在再往下走。

## 2. 盘点现有 443 监听

```bash
sudo grep -rnE 'listen[^;]*443' /etc/nginx/
```

逐行看清：哪些是 http 站点的 `listen 443 ssl` /
`listen [::]:443 ssl`（可能带 `http2`、`default_server`），哪些
已经是 stream 前门（如果你刚手改过）。目标状态：**改完后只有
stream 前门的 `listen 443;` 和 `listen [::]:443;` 还在 443**，
http 里一个 443 都不剩。`reuseport` 一律去掉（单 master 不需要，
只在部分监听上加还会导致连接被分到不同 server 上时好时坏）。

顺带确认 8443/8444/8445/8080 没被别的服务占用：

```bash
sudo ss -tlnp | grep -E ':(8080|8443|8444|8445)\b' || echo free
```

## 3. 合并 stream 前门和两级

把 `server/nginx-mtls-multidomain.conf` 的 `stream {}` 整块合并进
`nginx.conf` 顶层（与 `http {}` 平级，不要丢进 `conf.d/` 或
`sites-enabled/`，Debian 那里 include 在 `http {}` 内，stream
放进去直接报错）。替换掩护域名、证书路径、指纹占位符。两个坑
模板里已处理，别删：`map_hash_bucket_size 128;` 必须在 stream
内第一个 map 之前；`ssl_client_certificate` 指向掩护站
fullchain（诱饵 CA 名单），私有 CA 只放
`ssl_trusted_certificate`。

不要给任何一跳加 `proxy_protocol`：本配置全程不用 PROXY
protocol，只在某一跳加（比如 8445 的 listen 加了、前门没发）
会让那一跳的连接全部断掉。代价是其他站点和掩护站看到的来源
IP 恒为 `127.0.0.1`（日志、限速、按 IP allow/deny 都受影响），
接受不了就另行做全链路 PROXY protocol，不要半启用。

## 4. 逐站改端口

每个原有 HTTPS 站点，只改 listen 行，其余（证书路径、root、
location、重定向、HSTS）原样不动：

```nginx
# 改前
listen 443 ssl http2;            # 或 listen 443 ssl; + http2 on;
listen [::]:443 ssl http2;

# 改后（二选一，http2 写法保持站点原有新旧形式，只换地址端口）
listen 127.0.0.1:8445 ssl http2;                 # 旧写法，1.25.1 前
listen 127.0.0.1:8445 ssl;                       # 新写法，1.25.1+
http2 on;
```

注意：

- IPv6 的 `[::]:443` 行直接删掉，不用换成 `[::]:8445`：前门
  已在 `[::]:443` 收 IPv6，再经回环 v4 转给 8445。
- `default_server` 在同一个 listen 套接字上只能有一个：所有
  8445 站点里最多一个保留该标记（不留则第一个 server 是默认）。
  未知 SNI、无 SNI 的连接经前门 default 落到 8445，由这个
  default_server 应答（证书名不匹配是正常现象，和普通多 vhost
  443 行为一致）。
- 掩护域名原来的 http 站点（如果有）改成模板里的
  `listen 127.0.0.1:8080;` 明文后端，删掉它的
  `ssl_certificate*` 行（证书现在归第一级）；不要在 8445 再留
  一个掩护域名 vhost，掩护 SNI 永远到不了 8445，是死配置。
- 80 端口的 server 一行不动：HTTP→HTTPS 跳转和 ACME http-01
  验证照常。
- 其他站点因为 TLS 是透传的，证书和 HTTP/2 协商与迁移前一致；
  只有掩护站丢 HTTP/2（第一级 ALPN 只选 http/1.1）。

改完再盘点一遍，确认 http 里没有 443 残留：

```bash
sudo grep -rnE 'listen[^;]*443' /etc/nginx/
# 期望只剩 stream 前门的 listen 443; 和 listen [::]:443;
```

## 5. 检查并 reload

```bash
sudo nginx -t && sudo nginx -s reload
```

`nginx -t` 不过就先别 reload，按报错改；reload 不中断已有连接。

## 6. 验证三类流量

在**另一台机器**上测（或用 `--resolve` 绕开 DNS 缓存）：

```bash
# 1) 其他域名站点：内容、证书、HTTP/2 与迁移前一致
curl -sI https://other.example.com/
curl -s --http2 -o /dev/null -w '%{http_version} %{ssl_verify_result}\n' \
    https://other.example.com/
# 期望: 200（或站点原有状态码）、http_version=2、ssl_verify_result=0

# 2) 掩护域名无证书：看到掩护网站，而不是代理或报错
curl -sI https://cover.example.com/
curl -s https://cover.example.com/ | head
# 期望: 掩护站内容，http/1.1

# 3) 白名单设备经 SOCKS 通（在设备上，client.py 见 README）
python3 client/python/client.py --server cover.example.com:443 \
    --cert laptop.crt --key laptop.key --pool 4
curl --socks5-hostname 127.0.0.1:1080 https://example.com/ -I
# 期望: 目标站响应；同 CA 非白名单证书则应落掩护站、拿不到代理
```

再补一个未知 SNI 的预期行为确认（可选）：

```bash
curl -sk --resolve unknown.example.com:443:<SERVER_IP> \
    https://unknown.example.com/ -I
# 期望: 落到 8445 的 default_server 站点（-k 是因为证书名不匹配）
```

## 7. 证书续期注意

certbot 的 `--nginx` 插件会改 listen 指令、且预期 vhost 在 443
上，对这套布局可能重新加出 `listen 443 ssl` 的 http server（和
前门冲突）或匹配不到 vhost。续期改用 `certbot certonly`
（webroot 或 dns 验证）+ deploy hook 里
`nginx -t && nginx -s reload`；每次 certbot 跑完后复查：

```bash
sudo grep -rnE 'listen[^;]*443' /etc/nginx/
```

## 8. 回滚

```bash
sudo ls -d /etc/nginx.bak.*          # 找到第 1 步的备份
sudo rm -rf /etc/nginx.rollback-tmp  # 先挪开现状，留个后悔药
sudo mv /etc/nginx /etc/nginx.rollback-tmp
sudo cp -a /etc/nginx.bak.<时间戳> /etc/nginx
sudo nginx -t && sudo nginx -s reload
curl -sI https://other.example.com/  # 确认原有站点恢复
```

确认无误后再删 `/etc/nginx.rollback-tmp` 和备份目录。

## 9. 替代方案：备用端口版（不动已有站点）

如果不想迁移已有站点的监听端口，可以反过来让隧道让路：已有
站点和掩护站继续占 443 的 http vhost，stream 第一级改监听
8443（模板 `server/nginx-mtls-altport.conf`，即单域名版把
`listen 443 ssl` 换成 `listen 8443 ssl`），第二级和掩护站
后端不变，客户端用 `--server cover.example.com:8443` 连接，
云安全组/防火墙放行 8443。

```text
其他域名/掩护域名 ──443──> 原有 http 站点（配置零改动）
客户端            ──8443─> stream 第一级 (mTLS 终止)
                              白名单设备 ─> 127.0.0.1:8444 第二级 ─> 目标站:443
                              其他人     ─> 127.0.0.1:8080 掩护网站
```

取舍：

| | 前门版（本文） | 备用端口版 |
|---|---|---|
| 已有站点改动 | 监听改 8445，来源 IP 变回环 | 零改动 |
| certbot | 需避开 `--nginx` 插件 | 照旧 |
| 伪装 | 隧道与网站共用 443 | 8443 端口特征明显，扫端口可见 |
| 网络可用性 | 443 处处可达 | 只放行 80/443 的网络连不上 |

伪装和可用性优先选前门版；已有站点多、配置复杂、不想动
存量时选备用端口版。两者客户端和证书完全相同，只差
`--server` 的端口。
