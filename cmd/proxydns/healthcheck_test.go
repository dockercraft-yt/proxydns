package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func selfSigned(t *testing.T, dns []string, ips []net.IP) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "proxydns test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dns,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestHealthcheckTLS(t *testing.T) {
	cases := map[string]struct {
		dns []string
		ips []net.IP
	}{
		"dns name": {dns: []string{"proxydns.home.lan"}},
		"wildcard": {dns: []string{"*.home.lan"}},
		"ip":       {ips: []net.IP{net.ParseIP("192.168.1.10")}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cert, pemData := selfSigned(t, tc.dns, tc.ips)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
			srv.StartTLS()
			defer srv.Close()

			get := func(pemData []byte) error {
				cfg, err := healthcheckTLS(pemData)
				if err != nil {
					t.Fatal(err)
				}
				c := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
				resp, err := c.Get(srv.URL)
				if err == nil {
					_ = resp.Body.Close()
				}
				return err
			}

			if err := get(pemData); err != nil {
				t.Fatalf("own certificate rejected: %v", err)
			}
			// a certificate the server does not serve must not be trusted
			_, other := selfSigned(t, tc.dns, tc.ips)
			if err := get(other); err == nil {
				t.Fatal("foreign certificate accepted")
			}
		})
	}
}

func TestHealthcheckTLSInvalid(t *testing.T) {
	if _, err := healthcheckTLS([]byte("not a pem")); err == nil {
		t.Fatal("expected error for missing certificate")
	}
	_, noSAN := selfSigned(t, nil, nil)
	if _, err := healthcheckTLS(noSAN); err == nil {
		t.Fatal("expected error for certificate without SAN")
	}
}
