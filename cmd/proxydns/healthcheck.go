package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// healthcheck is used by the Docker HEALTHCHECK (the image has no curl).
func healthcheck() int {
	listen := os.Getenv("PROXYDNS_LISTEN")
	if listen == "" {
		listen = "127.0.0.1:8080"
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return 1
	}
	scheme := "http"
	tr := &http.Transport{}
	if certFile := os.Getenv("PROXYDNS_TLS_CERT"); certFile != "" {
		scheme = "https"
		pemData, err := os.ReadFile(certFile) // #nosec G304,G703 -- path comes from the operator's own configuration
		if err != nil {
			fmt.Fprintln(os.Stderr, "healthcheck:", err)
			return 1
		}
		tlsCfg, err := healthcheckTLS(pemData)
		if err != nil {
			fmt.Fprintln(os.Stderr, "healthcheck:", err)
			return 1
		}
		tr.TLSClientConfig = tlsCfg
	}
	c := &http.Client{Timeout: 3 * time.Second, Transport: tr}
	resp, err := c.Get(scheme + "://127.0.0.1:" + port + "/api/health") // #nosec G704 -- fixed loopback URL
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

// healthcheckTLS returns a client config that trusts exactly the server's own
// certificate (the PEM file it serves, including any chain) and verifies it
// normally. The check connects to 127.0.0.1, but the certificate is issued for
// the LAN name, so the expected name is taken from the certificate itself: an
// IP SAN if it has one, otherwise its first DNS name (a wildcard is expanded to
// a concrete name it covers).
func healthcheckTLS(pemData []byte) (*tls.Config, error) {
	roots := x509.NewCertPool()
	var leaf *x509.Certificate
	for rest := pemData; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		if leaf == nil {
			leaf = cert
		}
		roots.AddCert(cert)
	}
	if leaf == nil {
		return nil, errors.New("no certificate found in PROXYDNS_TLS_CERT")
	}
	var name string
	switch {
	case len(leaf.IPAddresses) > 0:
		name = leaf.IPAddresses[0].String()
	case len(leaf.DNSNames) > 0:
		name = leaf.DNSNames[0]
		if strings.HasPrefix(name, "*.") {
			name = "healthcheck" + name[1:]
		}
	default:
		return nil, errors.New("certificate has no DNS or IP subject alternative name")
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: name}, nil
}
