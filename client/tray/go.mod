module mtls-client-tray

go 1.23

require (
	golang.org/x/sys v0.30.0
	mtls-client v0.0.0
)

// The proxy core lives in the parent module (../proxy), shared with
// the zero-dependency command-line client. x/sys is only needed
// here, so it stays out of the command-line client's module graph.
replace mtls-client => ../
