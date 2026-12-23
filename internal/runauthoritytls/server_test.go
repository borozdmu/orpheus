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

func issueTLSFixtureCert(t *testing.T, serial int64, ca *x509.Certificate, signer ed25519.PrivateKey, name string, roles ...x509.ExtKeyUsage) (*x509.Certificate, ed25519.PrivateKey, []byte, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, BasicConstraintsValid: true, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	if len(roles) == 0 {
		tmpl.IsCA, tmpl.KeyUsage = true, x509.KeyUsageCertSign
	} else {
		tmpl.DNSNames, tmpl.ExtKeyUsage, tmpl.KeyUsage = []string{name}, roles, x509.KeyUsageDigitalSignature
	}
	if ca == nil {
		ca, signer = tmpl, key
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

func TestPinnedClientTLSBeforeApplication(t *testing.T) {
	const serverName, clientName = "tenant.core.test.invalid", "tenant.provider.test.invalid"
	ca, caKey, caPEM, _ := issueTLSFixtureCert(t, 1, nil, nil, "synthetic private CA")
	_, _, serverPEM, serverKey := issueTLSFixtureCert(t, 2, ca, caKey, serverName, x509.ExtKeyUsageServerAuth)
	_, _, clientPEM, clientKey := issueTLSFixtureCert(t, 3, ca, caKey, clientName, x509.ExtKeyUsageClientAuth)
	_, _, otherPEM, otherKey := issueTLSFixtureCert(t, 4, ca, caKey, clientName, x509.ExtKeyUsageClientAuth)
	_, _, wrongRole, _ := issueTLSFixtureCert(t, 5, ca, caKey, clientName, x509.ExtKeyUsageServerAuth)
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
	foreignCA, foreignKey, _, _ := issueTLSFixtureCert(t, 6, nil, nil, "foreign synthetic CA")
	intermediate, _, _, _ := issueTLSFixtureCert(t, 7, ca, caKey, "extra intermediate")
	_, _, foreignPEM, foreignLeafKey := issueTLSFixtureCert(t, 8, foreignCA, foreignKey, clientName, x509.ExtKeyUsageClientAuth)
	foreignPair, err := tls.X509KeyPair(foreignPEM, foreignLeafKey)
	if err != nil {
		t.Fatal(err)
	}
	useCertificate := func(pair tls.Certificate, certs ...[]byte) func(*tls.Config) {
		if len(certs) != 0 {
			pair.Certificate, pair.Leaf = certs, nil
		}
		return func(c *tls.Config) {
			// Always send the fixture chain, even if the client's optional
			// certificate selection policy would otherwise omit it.
			c.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &pair, nil }
		}
	}
	clientDER := clientPair.Certificate[0]
	for _, tc := range []struct {
		name      string
		change    func(*tls.Config)
		ok        bool
		seenCerts int
	}{
		{"leaf only", nil, true, 1},
		{"leaf and exact root", useCertificate(clientPair, clientDER, ca.Raw), true, 2},
		{"wrong pin", useCertificate(otherPair), false, 1},
		{"foreign optional root", useCertificate(clientPair, clientDER, foreignCA.Raw), false, 2},
		{"intermediate in place of root", useCertificate(clientPair, clientDER, intermediate.Raw), false, 2},
		{"third certificate", useCertificate(clientPair, clientDER, ca.Raw, intermediate.Raw), false, 3},
		{"reordered root and leaf", useCertificate(clientPair, ca.Raw, clientDER), false, 2},
		{"foreign tenant leaf", useCertificate(foreignPair, foreignPair.Certificate[0], foreignCA.Raw), false, 0},
		{"without certificate", func(c *tls.Config) { c.Certificates = nil }, false, 0},
		{"without ALPN", func(c *tls.Config) { c.NextProtos = nil }, false, 0},
		{"incorrect SNI", func(c *tls.Config) { c.ServerName = "wrong.core.test.invalid" }, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer func() { _ = a.Close(); _ = b.Close() }()
			deadline := time.Now().Add(time.Second)
			_ = a.SetDeadline(deadline)
			_ = b.SetDeadline(deadline)
			serverConfig := valid.Clone()
			var seenCerts int
			serverConfig.VerifyConnection = func(state tls.ConnectionState) error {
				seenCerts = len(state.PeerCertificates)
				return valid.VerifyConnection(state)
			}
			server := tls.Server(a, serverConfig)
			done := make(chan error, 1)
			go func() { done <- server.HandshakeContext(t.Context()) }()
			config := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, ServerName: serverName, NextProtos: []string{ALPN}, Certificates: []tls.Certificate{clientPair}}
			if tc.change != nil {
				tc.change(config)
			}
			clientErr := tls.Client(b, config).HandshakeContext(t.Context())
			if serverErr := <-done; tc.ok && (clientErr != nil || serverErr != nil) || !tc.ok && serverErr == nil {
				t.Fatalf("wrong TLS outcome: client=%v server=%v", clientErr, serverErr)
			}
			if seenCerts != tc.seenCerts {
				t.Fatalf("verified callback saw %d presented certificates; want %d", seenCerts, tc.seenCerts)
			}
		})
	}
}
