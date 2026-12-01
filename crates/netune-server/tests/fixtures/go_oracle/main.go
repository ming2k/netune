// Go-side oracle fixture for netune's Go-profile differential test.
//
// Standard library only: `go run main.go <ca-der> <url> <mode>` works from
// this directory without a go.mod. The program sends one request whose
// header set the mode names, through `net/http` (ALPN h2 over TLS), and
// prints the response body. The receiving end observes the raw HEADERS
// order; this program only guarantees *which* headers are set and in which
// insertion order.
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

func main() {
	caPath, url, mode := os.Args[1], os.Args[2], os.Args[3]

	der, err := os.ReadFile(caPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "read ca:", err)
		os.Exit(1)
	}
	// The fixture is stdlib-only: wrap the DER in PEM here rather than
	// depend on an encoder on the Rust side.
	var buf bytes.Buffer
	buf.WriteString("-----BEGIN CERTIFICATE-----\n")
	b64 := base64.StdEncoding.EncodeToString(der)
	for len(b64) > 64 {
		buf.WriteString(b64[:64] + "\n")
		b64 = b64[64:]
	}
	buf.WriteString(b64 + "\n-----END CERTIFICATE-----\n")
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(buf.Bytes()) {
		fmt.Fprintln(os.Stderr, "bad ca pem")
		os.Exit(1)
	}

	client := &http.Client{
		// Bounded so a wedged exchange fails the oracle instead of hanging it.
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				ServerName: "localhost",
				MinVersion: tls.VersionTLS12,
			},
			ForceAttemptHTTP2: true,
			DisableKeepAlives: true,
		},
	}

	var req *http.Request
	switch mode {
	case "get-default":
		req, err = http.NewRequest("GET", url, nil)
	case "post-body":
		req, err = http.NewRequest("POST", url, bytes.NewBuffer(make([]byte, 13)))
	case "post-empty":
		req, err = http.NewRequest("POST", url, nil)
	case "post-app-headers":
		req, err = http.NewRequest("POST", url, bytes.NewBuffer(make([]byte, 13)))
		if err == nil {
			// Fixed insertion order: the map-iteration base the oracle
			// expects rotations of.
			req.Header.Set("User-Agent", "app-agent/9")
			req.Header.Set("Accept-Encoding", "identity")
			req.Header.Set("X-Trace-A", "a")
			req.Header.Set("X-Trace-B", "b")
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown mode", mode)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "build request:", err)
		os.Exit(1)
	}

	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, "request:", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != 200 {
		fmt.Fprintln(os.Stderr, "status", resp.StatusCode)
		os.Exit(1)
	}
	fmt.Println("OK")
}
