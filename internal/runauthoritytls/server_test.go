package runauthoritytls

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestPinnedClientTLSBeforeApplication(t *testing.T) {
	const serverName, clientName = "tenant.core.test.invalid", "tenant.provider.test.invalid"
	now := time.Now()
	issue := func(serial int64, ca *x509.Certificate, signer ed25519.PrivateKey, name string, roles ...x509.ExtKeyUsage) (*x509.Certificate, ed25519.PrivateKey, []byte, []byte) {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, BasicConstraintsValid: true, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
		if ca == nil {
			tmpl.IsCA, tmpl.KeyUsage = true, x509.KeyUsageCertSign
			ca, signer = tmpl, key
		} else {
			tmpl.DNSNames, tmpl.ExtKeyUsage, tmpl.KeyUsage = []string{name}, roles, x509.KeyUsageDigitalSignature
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	}
	ca, caKey, caPEM, _ := issue(1, nil, nil, "synthetic private CA")
	_, _, serverPEM, serverKey := issue(2, ca, caKey, serverName, x509.ExtKeyUsageServerAuth)
	_, _, clientPEM, clientKey := issue(3, ca, caKey, clientName, x509.ExtKeyUsageClientAuth)
	_, _, otherPEM, otherKey := issue(4, ca, caKey, clientName, x509.ExtKeyUsageClientAuth)
	_, _, wrongRole, _ := issue(5, ca, caKey, clientName, x509.ExtKeyUsageServerAuth)
	valid, keys, err := serverConfig(serverName, clientName, caPEM, serverPEM, serverKey, clientPEM)
	if err != nil || len(keys) != 3 || keys[0] == keys[1] || keys[0] == keys[2] || keys[1] == keys[2] {
		t.Fatalf("valid config rejected: %v", err)
	}
	for _, tc := range []struct {
		name                    string
		ca, server, key, client []byte
	}{
		{"wrong key", caPEM, serverPEM, clientKey, clientPEM},
		{"wrong role", caPEM, serverPEM, serverKey, wrongRole},
		{"wrong identity", caPEM, serverPEM, serverKey, serverPEM},
		{"CA bundle", append(append([]byte(nil), caPEM...), caPEM...), serverPEM, serverKey, clientPEM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if config, _, err := serverConfig(serverName, clientName, tc.ca, tc.server, tc.key, tc.client); err == nil || config != nil {
				t.Fatal("invalid enrollment accepted")
			}
		})
	}
	clientPair, err := tls.X509KeyPair(clientPEM, clientKey)
	if err != nil {
		t.Fatal(err)
	}
	otherPair, err := tls.X509KeyPair(otherPEM, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for _, tc := range []struct {
		name   string
		change func(*tls.Config)
	}{
		{"valid", nil},
		{"wrong pin", func(c *tls.Config) { c.Certificates = []tls.Certificate{otherPair} }},
		{"without certificate", func(c *tls.Config) { c.Certificates = nil }},
		{"without ALPN", func(c *tls.Config) { c.NextProtos = nil }},
		{"incorrect SNI", func(c *tls.Config) { c.ServerName = "wrong.core.test.invalid" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer func() { _ = a.Close(); _ = b.Close() }()
			deadline := time.Now().Add(time.Second)
			_ = a.SetDeadline(deadline)
			_ = b.SetDeadline(deadline)
			server := tls.Server(a, valid)
			done := make(chan error, 1)
			go func() { done <- server.HandshakeContext(t.Context()) }()
			config := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, ServerName: serverName, NextProtos: []string{ALPN}, Certificates: []tls.Certificate{clientPair}}
			if tc.change != nil {
				tc.change(config)
			}
			clientErr := tls.Client(b, config).HandshakeContext(t.Context())
			if serverErr := <-done; tc.change == nil && (clientErr != nil || serverErr != nil) || tc.change != nil && serverErr == nil {
				t.Fatalf("wrong TLS outcome: client=%v server=%v", clientErr, serverErr)
			}
		})
	}
}
