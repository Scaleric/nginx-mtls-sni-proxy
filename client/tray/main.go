//go:build windows

// Command mtls-client-tray is the Windows system-tray variant of
// mtls-client. It runs the same proxy core (../proxy) with no
// console window: configuration comes from config.json next to the
// executable, logs go to %LOCALAPPDATA%\mtls-client\mtls-client.log,
// The tray icon is green while the SOCKS5 listener is enabled and
// gray while disabled; clicking it (either button) only opens the
// menu, and toggling requires the explicit menu item so a stray
// click cannot stop the proxy.
//
// Build with -ldflags "-H=windowsgui" so no console appears.
// The only third-party dependency is golang.org/x/sys (official Go
// project) for Win32 bindings; the command-line client stays
// zero-dependency.
package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"mtls-client/proxy"
)

var version = "dev"

// fileConfig mirrors config.json; fields correspond to the
// command-line flags of mtls-client.
type fileConfig struct {
	Server                   string  `json:"server"`
	SNI                      string  `json:"sni"`
	Cert                     string  `json:"cert"`
	Key                      string  `json:"key"`
	CAFile                   string  `json:"ca_file"`
	Listen                   string  `json:"listen"`
	Pool                     int     `json:"pool"`
	PoolIdleTimeout          float64 `json:"pool_idle_timeout"`
	AnswerConnectivityChecks bool    `json:"answer_connectivity_checks"`
}

const exampleConfig = `{
  "server": "cover.example.com:443",
  "cert": "laptop.crt",
  "key": "laptop.key",
  "listen": "127.0.0.1:1080",
  "pool": 4,
  "pool_idle_timeout": 120,
  "ca_file": "",
  "sni": "",
  "answer_connectivity_checks": false
}
`

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procRegisterClassExW   = user32.NewProc("RegisterClassExW")
	procCreateWindowExW    = user32.NewProc("CreateWindowExW")
	procDefWindowProcW     = user32.NewProc("DefWindowProcW")
	procGetMessageW        = user32.NewProc("GetMessageW")
	procTranslateMessage   = user32.NewProc("TranslateMessage")
	procDispatchMessageW   = user32.NewProc("DispatchMessageW")
	procPostQuitMessage    = user32.NewProc("PostQuitMessage")
	procPostMessageW       = user32.NewProc("PostMessageW")
	procRegisterWindowMsgW = user32.NewProc("RegisterWindowMessageW")
	procCreatePopupMenu    = user32.NewProc("CreatePopupMenu")
	procAppendMenuW        = user32.NewProc("AppendMenuW")
	procTrackPopupMenu     = user32.NewProc("TrackPopupMenu")
	procDestroyMenu        = user32.NewProc("DestroyMenu")
	procSetForegroundWin   = user32.NewProc("SetForegroundWindow")
	procGetCursorPos       = user32.NewProc("GetCursorPos")
	procMessageBoxW        = user32.NewProc("MessageBoxW")
	procCreateIconFromRes  = user32.NewProc("CreateIconFromResourceEx")
	procDestroyIcon        = user32.NewProc("DestroyIcon")
	procShellNotifyIconW   = shell32.NewProc("Shell_NotifyIconW")
	procShellExecuteW      = shell32.NewProc("ShellExecuteW")
	procGetModuleHandleW   = kernel32.NewProc("GetModuleHandleW")
)

const (
	wmApp           = 0x8000
	wmTrayCallback  = wmApp + 1
	wmCommand       = 0x0111
	wmDestroy       = 0x0002
	wmNull          = 0x0000
	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	wmContextMenu   = 0x007B

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString    = 0x00000000
	mfSeparator = 0x00000800
	mfGrayed    = 0x00000001
	mfDisabled  = 0x00000002

	tpmRightButton = 0x0002
	tpmBottomAlign = 0x0020

	mbOK            = 0x00000000
	mbIconError     = 0x00000010
	mbIconInfo      = 0x00000040
	mbSetForeground = 0x00010000

	idStatus = 1001
	idToggle = 1002
	idLog    = 1003
	idQuit   = 1004

	trayUID = 1
)

type point struct{ X, Y int32 }

type msg struct {
	Hwnd    windows.HWND
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       windows.Handle
	Cursor     windows.Handle
	Background windows.Handle
	MenuName   *uint16
	ClassName  *uint16
	IconSm     windows.Handle
}

type notifyIconData struct {
	Size            uint32
	Hwnd            windows.HWND
	ID              uint32
	Flags           uint32
	CallbackMessage uint32
	Icon            windows.Handle
	Tip             [128]uint16
	State           uint32
	StateMask       uint32
	Info            [256]uint16
	Timeout         uint32
	InfoTitle       [64]uint16
	InfoFlags       uint32
	GUID            [16]byte
	BalloonIcon     windows.Handle
}

type app struct {
	cfg            *proxy.Config
	exeDir         string
	srv            *proxy.Server
	running        bool
	hwnd           windows.HWND
	iconEnabled    windows.Handle
	iconDisabled   windows.Handle
	logPath        string
	taskbarCreated uint32
}

func main() {
	// Single instance: named mutex in the session namespace.
	mutexName, _ := windows.UTF16PtrFromString(`Local\mtls-client-tray`)
	mutex, err := windows.CreateMutex(nil, false, mutexName)
	if err == windows.ERROR_ALREADY_EXISTS {
		messageBox("mtls-client 托盘版已在运行。", mbOK|mbIconInfo)
		return
	}
	if err != nil {
		messageBox("创建单实例互斥体失败："+err.Error(), mbOK|mbIconError)
		return
	}
	defer windows.CloseHandle(mutex)

	exe, err := os.Executable()
	if err != nil {
		messageBox("无法定位程序路径："+err.Error(), mbOK|mbIconError)
		return
	}
	exeDir := filepath.Dir(exe)

	logPath, logFile := openLog()
	if logFile != nil {
		defer logFile.Close()
		log.SetOutput(logFile)
	}
	log.SetFlags(log.LstdFlags)
	log.Printf("mtls-client-tray %s starting", version)

	cfg, err := loadConfig(exeDir)
	if err != nil {
		log.Printf("config error: %v", err)
		messageBox(err.Error(), mbOK|mbIconError)
		return
	}

	a := &app{cfg: cfg, exeDir: exeDir, logPath: logPath}
	if err := a.startProxy(); err != nil {
		log.Printf("start failed: %v", err)
		messageBox("启动 SOCKS5 监听失败："+err.Error()+
			"\n\n日志："+logPath, mbOK|mbIconError)
		return
	}
	if err := a.runTray(); err != nil {
		log.Printf("tray failed: %v", err)
		messageBox("托盘初始化失败："+err.Error(), mbOK|mbIconError)
	}
	a.stopProxy()
	log.Printf("mtls-client-tray exiting")
}

func openLog() (string, *os.File) {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = os.TempDir()
	}
	dir := filepath.Join(base, "mtls-client")
	_ = os.MkdirAll(dir, 0o755)
	path := filepath.Join(dir, "mtls-client.log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return path, nil
	}
	return path, f
}

func loadConfig(exeDir string) (*proxy.Config, error) {
	path := filepath.Join(exeDir, "config.json")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		example := filepath.Join(exeDir, "config.example.json")
		if _, statErr := os.Stat(example); os.IsNotExist(statErr) {
			_ = os.WriteFile(example, []byte(exampleConfig), 0o644)
		}
		return nil, fmt.Errorf("未找到配置文件 config.json。\n\n"+
			"已在程序目录生成 config.example.json，"+
			"请改名为 config.json 并填入掩护域名与设备证书路径后重新运行。\n\n目录：%s", exeDir)
	}
	if err != nil {
		return nil, fmt.Errorf("读取 config.json 失败：%w", err)
	}
	fc := fileConfig{Listen: "127.0.0.1:1080", PoolIdleTimeout: 120}
	if err := json.Unmarshal(data, &fc); err != nil {
		return nil, fmt.Errorf("config.json 解析失败：%w", err)
	}
	if fc.Server == "" || fc.Cert == "" || fc.Key == "" {
		return nil, fmt.Errorf("config.json 缺少必填字段 server / cert / key。")
	}
	resolve := func(p string) string {
		if p == "" || filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(exeDir, p)
	}
	return &proxy.Config{
		Listen:                   fc.Listen,
		Server:                   fc.Server,
		SNI:                      fc.SNI,
		CertFile:                 resolve(fc.Cert),
		KeyFile:                  resolve(fc.Key),
		CAFile:                   resolve(fc.CAFile),
		PoolSize:                 fc.Pool,
		PoolIdleTimeout:          time.Duration(fc.PoolIdleTimeout * float64(time.Second)),
		AnswerConnectivityChecks: fc.AnswerConnectivityChecks,
	}, nil
}

func (a *app) startProxy() error {
	srv, err := proxy.New(a.cfg)
	if err != nil {
		return err
	}
	if err := srv.Start(); err != nil {
		return err
	}
	a.srv = srv
	a.running = true
	return nil
}

func (a *app) stopProxy() {
	if a.srv != nil {
		a.srv.Stop()
		a.srv = nil
	}
	a.running = false
}

func (a *app) toggle() {
	if a.running {
		a.stopProxy()
		log.Printf("socks5 listener stopped by user")
	} else {
		// Re-read config.json on every enable so edits made while
		// disabled take effect without restarting the tray app.
		// On error keep the previous config and stay disabled.
		cfg, err := loadConfig(a.exeDir)
		if err != nil {
			log.Printf("config reload failed: %v", err)
			messageBox("重新读取 config.json 失败，仍为停用状态：\n\n"+err.Error(), mbOK|mbIconError)
			a.updateIcon()
			return
		}
		a.cfg = cfg
		log.Printf("config reloaded: server=%s listen=%s", cfg.Server, cfg.Listen)
		if err := a.startProxy(); err != nil {
			log.Printf("restart failed: %v", err)
			messageBox("启用 SOCKS5 监听失败："+err.Error(), mbOK|mbIconError)
		} else {
			log.Printf("socks5 listener started by user")
		}
	}
	a.updateIcon()
}

func (a *app) statusText() string {
	if a.running && a.srv != nil {
		return fmt.Sprintf("● 已启用 · %s · 连接 %d",
			a.srv.Addr(), a.srv.ActiveConns())
	}
	return "○ 已停用"
}

func (a *app) currentIcon() windows.Handle {
	if a.running {
		return a.iconEnabled
	}
	return a.iconDisabled
}

// --- tray window -----------------------------------------------------

func (a *app) runTray() error {
	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, _ := windows.UTF16PtrFromString("mtls-client-tray")
	wc := wndClassEx{
		Size:      uint32(unsafe.Sizeof(wndClassEx{})),
		WndProc:   windows.NewCallback(a.wndProc),
		Instance:  windows.Handle(hInst),
		ClassName: className,
	}
	if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return fmt.Errorf("RegisterClassEx: %w", err)
	}
	// HWND_MESSAGE (-3): message-only window, never visible.
	hwnd, _, err := procCreateWindowExW.Call(
		0, uintptr(unsafe.Pointer(className)), 0, 0,
		0, 0, 0, 0,
		^uintptr(2), // HWND_MESSAGE = (HWND)-3
		0, hInst, 0)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowEx: %w", err)
	}
	a.hwnd = windows.HWND(hwnd)

	if a.iconEnabled, err = loadEmbeddedIcon(iconEnabledICO); err != nil {
		log.Printf("enabled icon load failed: %v", err)
	}
	if a.iconDisabled, err = loadEmbeddedIcon(iconDisabledICO); err != nil {
		log.Printf("disabled icon load failed: %v", err)
	}

	tbName, _ := windows.UTF16PtrFromString("TaskbarCreated")
	tb, _, _ := procRegisterWindowMsgW.Call(uintptr(unsafe.Pointer(tbName)))
	a.taskbarCreated = uint32(tb)

	if err := a.addIcon(); err != nil {
		return err
	}
	defer a.deleteIcon()

	var m msg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

func (a *app) wndProc(hwnd windows.HWND, message uint32,
	wParam, lParam uintptr) uintptr {
	switch {
	case message == wmTrayCallback:
		switch uint32(lParam) {
		case wmLButtonUp, wmLButtonDblClk, wmRButtonUp, wmContextMenu:
			// Any click only opens the menu; toggling requires the
			// explicit menu item, so a stray click cannot stop
			// the proxy.
			a.showMenu()
		}
		return 0
	case message == wmCommand:
		switch uint16(wParam) {
		case idToggle:
			a.toggle()
		case idLog:
			a.openLogFile()
		case idQuit:
			procPostQuitMessage.Call(0)
		}
		return 0
	case a.taskbarCreated != 0 && message == a.taskbarCreated:
		// Explorer restarted; re-add the icon.
		_ = a.addIcon()
		return 0
	case message == wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(
		uintptr(hwnd), uintptr(message), wParam, lParam)
	return r
}

func (a *app) notifyData() notifyIconData {
	nid := notifyIconData{
		Hwnd:            a.hwnd,
		ID:              trayUID,
		Flags:           nifMessage | nifIcon | nifTip,
		CallbackMessage: wmTrayCallback,
		Icon:            a.currentIcon(),
	}
	nid.Size = uint32(unsafe.Sizeof(nid))
	tip := "mtls-client · " + a.statusText()
	utf16, _ := windows.UTF16FromString(tip)
	copy(nid.Tip[:], utf16)
	return nid
}

func (a *app) addIcon() error {
	nid := a.notifyData()
	r, _, err := procShellNotifyIconW.Call(nimAdd,
		uintptr(unsafe.Pointer(&nid)))
	if r == 0 {
		return fmt.Errorf("Shell_NotifyIcon(NIM_ADD): %w", err)
	}
	return nil
}

// updateIcon refreshes icon (green/gray by state) and tooltip.
func (a *app) updateIcon() {
	nid := a.notifyData()
	procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (a *app) deleteIcon() {
	nid := a.notifyData()
	procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
	for _, icon := range []windows.Handle{a.iconEnabled, a.iconDisabled} {
		if icon != 0 {
			procDestroyIcon.Call(uintptr(icon))
		}
	}
}

func (a *app) showMenu() {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)
	appendItem := func(flags uintptr, id uintptr, text string) {
		p, _ := windows.UTF16PtrFromString(text)
		procAppendMenuW.Call(menu, flags, id, uintptr(unsafe.Pointer(p)))
	}
	appendItem(mfString|mfGrayed|mfDisabled, idStatus, a.statusText())
	procAppendMenuW.Call(menu, mfSeparator, 0, 0)
	toggleText := "停用 SOCKS5（当前已启用）"
	if !a.running {
		toggleText = "启用 SOCKS5（当前已停用）"
	}
	appendItem(mfString, idToggle, toggleText)
	appendItem(mfString, idLog, "打开日志")
	procAppendMenuW.Call(menu, mfSeparator, 0, 0)
	appendItem(mfString, idQuit, "退出")

	var pt point
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWin.Call(uintptr(a.hwnd))
	procTrackPopupMenu.Call(menu, tpmRightButton|tpmBottomAlign,
		uintptr(pt.X), uintptr(pt.Y), 0, uintptr(a.hwnd), 0)
	// Required so the menu dismisses correctly on the next click.
	procPostMessageW.Call(uintptr(a.hwnd), wmNull, 0, 0)
}

func (a *app) openLogFile() {
	verb, _ := windows.UTF16PtrFromString("open")
	file, _ := windows.UTF16PtrFromString(a.logPath)
	procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)), 0, 0, 1 /* SW_SHOWNORMAL */)
}

func messageBox(text string, flags uintptr) {
	t, _ := windows.UTF16PtrFromString(text)
	title, _ := windows.UTF16PtrFromString("mtls-client")
	procMessageBoxW.Call(0, uintptr(unsafe.Pointer(t)),
		uintptr(unsafe.Pointer(title)), flags|mbSetForeground)
}

// loadEmbeddedIcon parses the embedded .ico directory and creates an
// HICON from its first image entry.
func loadEmbeddedIcon(iconICO []byte) (windows.Handle, error) {
	if len(iconICO) < 6+16 {
		return 0, fmt.Errorf("icon.ico too small")
	}
	count := binary.LittleEndian.Uint16(iconICO[4:6])
	if count == 0 {
		return 0, fmt.Errorf("icon.ico has no images")
	}
	entry := iconICO[6 : 6+16]
	size := binary.LittleEndian.Uint32(entry[8:12])
	offset := binary.LittleEndian.Uint32(entry[12:16])
	if int(offset)+int(size) > len(iconICO) {
		return 0, fmt.Errorf("icon.ico entry out of range")
	}
	img := iconICO[offset : offset+size]
	// CreateIconFromResourceEx(presbits, size, TRUE, 0x00030000,
	// cx, cy, flags) with cx=cy=0 uses the image's own size.
	r, _, err := procCreateIconFromRes.Call(
		uintptr(unsafe.Pointer(&img[0])), uintptr(size), 1,
		0x00030000, 0, 0, 0)
	if r == 0 {
		return 0, fmt.Errorf("CreateIconFromResourceEx: %w", err)
	}
	return windows.Handle(r), nil
}
