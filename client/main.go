// Command mtls-client is the local SOCKS5 client for the mTLS SNI
// tunnel. It is a zero-dependency Go port of python/client.py with
// identical flags and behavior; the proxy logic lives in the proxy
// package, shared with the Windows tray client (tray/).
//
//	App -> SOCKS5 (this process) -> outer TLS 1.3 (SNI = cover
//	domain, client certificate presented) -> Nginx stream stage 1
//	(mTLS optional, fingerprint allowlist) -> Nginx stream stage 2
//	(ssl_preread on the inner ClientHello) -> target site:443.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"mtls-client/proxy"
)

var version = "dev"

func main() {
	log.SetFlags(0)
	log.SetOutput(os.Stderr)

	cfg := &proxy.Config{}
	var poolIdleSeconds float64
	var showVersion bool
	flag.StringVar(&cfg.Listen, "listen", "127.0.0.1:1080",
		"SOCKS5 listen address host:port")
	flag.StringVar(&cfg.Server, "server", "",
		"cover host:port to dial (required)")
	flag.StringVar(&cfg.SNI, "sni", "",
		"outer SNI (default: server host)")
	flag.StringVar(&cfg.CertFile, "cert", "",
		"device client certificate (required)")
	flag.StringVar(&cfg.KeyFile, "key", "",
		"device client private key (required)")
	flag.StringVar(&cfg.CAFile, "ca-file", "",
		"CA bundle for verifying the cover cert "+
			"(default: system roots; use for self-signed tests)")
	flag.IntVar(&cfg.PoolSize, "pool", 0,
		"pre-established outer connections to keep ready "+
			"(default 0; try 4). Nginx preread_timeout and "+
			"proxy_timeout must exceed -pool-idle-timeout")
	flag.Float64Var(&poolIdleSeconds, "pool-idle-timeout", 120,
		"seconds before a pooled connection is discarded")
	flag.BoolVar(&cfg.AnswerConnectivityChecks,
		"answer-connectivity-checks", false,
		"answer known OS connectivity-probe hosts (port 80) "+
			"locally with a canned success response instead of "+
			"rejecting them; the OS will report online even if "+
			"the tunnel is down")
	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.Parse()

	if showVersion {
		fmt.Println("mtls-client", version)
		return
	}
	if cfg.Server == "" || cfg.CertFile == "" || cfg.KeyFile == "" {
		fmt.Fprintln(os.Stderr,
			"-server, -cert and -key are required")
		flag.Usage()
		os.Exit(2)
	}
	cfg.PoolIdleTimeout = time.Duration(poolIdleSeconds * float64(time.Second))

	srv, err := proxy.New(cfg)
	if err != nil {
		log.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		log.Fatal(err)
	}
	select {}
}
