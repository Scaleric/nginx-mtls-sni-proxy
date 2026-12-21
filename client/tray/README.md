# mtls-client 托盘版（Windows）

命令行版的 Windows 系统托盘变体：双击运行、无黑窗口，代理逻辑与
命令行版共用同一份核心代码（`../proxy`），行为一致（只代理带 SNI
的 TCP 443、UDP 拒绝、连接池等）。

## 用法

1. 下载 Release 里的 `mtls-client-tray-windows-amd64.exe`，和设备
   证书/私钥放在同一目录。
2. 把同目录的 `config.example.json` 改名为 `config.json` 并修改：
   `server` 填掩护域名:443，`cert`/`key` 填设备证书路径（相对
   路径按 exe 所在目录解析）。其余字段与命令行参数一一对应：
   `listen`、`pool`、`pool_idle_timeout`、`ca_file`、`sni`、
   `answer_connectivity_checks`。
3. 双击 exe，托盘区出现图标即已在监听（默认 `127.0.0.1:1080`，
   应用里用 socks5h 远程解析）。

`config.json` 缺失时程序会生成 `config.example.json` 并弹窗说明
修改 `config.json` 后，在托盘菜单里停用再启用即可生效（每次启用都会重新读取配置，含证书文件），无需退出程序；新配置有误时会弹窗报错并保持停用，修正后再启用。
后退出；配置错误同样弹窗说明，不会静默失败。重复双击只会提示
已在运行（单实例）。

## 托盘菜单

- **图标颜色表示状态**：绿色对勾 = 已启用，灰色横线 = 已停用；
  悬停提示同样写明已启用/已停用和监听地址。
- **单击图标（左键或右键）**：只弹出菜单，不会启停，避免误触。
- **菜单**：第一行显示状态（● 已启用/○ 已停用、监听地址、
  当前连接数），下面是启用/停用（文案带当前状态）、打开日志、
  退出。启停只能点菜单项；停用只关监听，已建立的连接不受影响。

## 日志

`%LOCALAPPDATA%\mtls-client\mtls-client.log`（追加写入），右键
菜单「打开日志」可直接打开。

## 与命令行版的区别

| | 命令行版 | 托盘版 |
|---|---|---|
| 平台 | Linux/macOS/Windows | 仅 Windows amd64 |
| 配置 | 命令行参数 | exe 同目录 `config.json` |
| 窗口 | 控制台 | 无窗口，托盘图标 |
| 依赖 | 零第三方依赖 | `golang.org/x/sys`（Go 官方项目，Win32 绑定） |
| 日志 | stderr | `%LOCALAPPDATA%\mtls-client\mtls-client.log` |

托盘版不带自启功能，需要开机自启请自行用计划任务指向 exe
（工作目录设为 exe 所在目录）。

## 从源码构建

```bash
# 在 client/ 目录
make dist/mtls-client-tray-windows-amd64.exe
# 或手动
cd tray && GOOS=windows GOARCH=amd64 go build -ldflags="-H=windowsgui" .
```

需要 Go ≥1.23。`-H=windowsgui` 是关键：没有它双击会弹黑窗口。
