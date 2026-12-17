// Loopback-only probe. Run from the parent of fixtures.
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func read(name string) []byte {
	b, err := os.ReadFile("fixtures/" + name)
	if err != nil {
		panic(err)
	}
	return b
}
func cert(name string) *x509.Certificate {
	c, err := x509.ParseCertificate(read(name + ".der"))
	if err != nil {
		panic(err)
	}
	return c
}

var veto = errors.New("callback veto")

func verdict(err error) (string, string) {
	if err == nil {
		return "allow", "ok"
	}
	var unknown x509.UnknownAuthorityError
	var mismatch x509.HostnameError
	var invalid x509.CertificateInvalidError
	var verification *tls.CertificateVerificationError
	switch {
	case errors.Is(err, veto):
		return "deny", "callback-veto"
	case strings.Contains(err.Error(), "denied by ca-certs"):
		return "deny", "compiled-deny"
	case strings.Contains(err.Error(), "trust store is broken"):
		return "deny", "compiled-broken"
	case errors.As(err, &mismatch):
		return "deny", "hostname"
	case errors.As(err, &unknown):
		return "deny", "unknown-authority"
	case errors.As(err, &invalid):
		return "deny", fmt.Sprintf("invalid-%d", invalid.Reason)
	case errors.As(err, &verification):
		return "deny", fmt.Sprintf("%T", verification.Err)
	default:
		return "error", fmt.Sprintf("%T", err)
	}
}
func main() {
	if len(os.Args) != 4 {
		panic("need phase host port")
	}
	phase, host, port := os.Args[1], os.Args[2], os.Args[3]
	leaf, issuer, root := cert("leaf"), cert("issuer"), cert("root")
	inter := x509.NewCertPool()
	inter.AddCert(issuer)
	bin := filepath.Base(os.Args[0])
	for _, mode := range []string{"nil", "system", "explicit", "appended", "empty", "callback"} {
		var roots *x509.CertPool
		switch mode {
		case "system", "appended":
			var err error
			roots, err = x509.SystemCertPool()
			if err != nil {
				panic(err)
			}
			if mode == "appended" && !roots.AppendCertsFromPEM(read("root.pem")) {
				panic("append")
			}
		case "explicit", "callback":
			roots = x509.NewCertPool()
			roots.AddCert(root)
		case "empty":
			roots = x509.NewCertPool()
		}
		peer, connection := 0, 0
		emit := func(start time.Time, kind string, err error, resume bool) {
			decision, reason := verdict(err)
			fmt.Printf("go-probe\t%s\t%s\t%s\t%d\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%t\t%d\t%d\t%d\n", bin, runtime.Version(), os.Getenv("GO_PROBE_TARGET"), os.Getuid(), os.Geteuid(), phase, host, mode, kind, decision, reason, resume, peer, connection, time.Since(start).Microseconds())
		}
		if mode != "callback" {
			start := time.Now()
			_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: host})
			emit(start, "verify", err, false)
		}
		if port == "0" {
			continue
		}
		cfg := &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, ClientSessionCache: tls.NewLRUClientSessionCache(2),
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				peer++
				if len(raw) < 2 || !bytes.Equal(raw[0], leaf.Raw) || !bytes.Equal(raw[1], issuer.Raw) {
					return errors.New("unexpected chain")
				}
				return nil
			},
			VerifyConnection: func(state tls.ConnectionState) error {
				connection++
				if mode == "callback" {
					return veto
				}
				return nil
			}}
		for _, kind := range []string{"full", "cached"} {
			peer, connection = 0, 0
			start := time.Now()
			c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", "127.0.0.1:"+port, cfg)
			resumed := false
			if err == nil {
				resumed = c.ConnectionState().DidResume
				c.Close()
			}
			emit(start, kind, err, resumed)
			if err != nil {
				break
			}
		}
	}
}
