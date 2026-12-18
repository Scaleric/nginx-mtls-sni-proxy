# Cross-compile static binaries into dist/. The command-line client
# has no third-party deps; the tray client (tray/, own go.mod) uses
# golang.org/x/sys for Win32 bindings.
VERSION ?= 1.0.0
LDFLAGS := -s -w -X main.version=$(VERSION)
export CGO_ENABLED := 0

.PHONY: all clean
all: dist/mtls-client-linux-amd64 dist/mtls-client-linux-arm64 \
     dist/mtls-client-windows-amd64.exe dist/mtls-client-darwin-arm64 \
     dist/mtls-client-tray-windows-amd64.exe
	cd dist && sha256sum mtls-client-* > SHA256SUMS

dist/mtls-client-linux-amd64: main.go go.mod proxy/proxy.go
	mkdir -p dist
	GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o $@ .

dist/mtls-client-linux-arm64: main.go go.mod proxy/proxy.go
	mkdir -p dist
	GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o $@ .

dist/mtls-client-windows-amd64.exe: main.go go.mod proxy/proxy.go
	mkdir -p dist
	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o $@ .

dist/mtls-client-tray-windows-amd64.exe: tray/main.go tray/go.mod tray/icon.go proxy/proxy.go
	mkdir -p dist
	cd tray && GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS) -H=windowsgui" -o ../$@ .

dist/mtls-client-darwin-arm64: main.go go.mod proxy/proxy.go
	mkdir -p dist
	GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o $@ .

clean:
	rm -rf dist
