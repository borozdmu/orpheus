//go:build linux && authorityfixture

// Package testfixture is compiled only into the synthetic Linux authority suite.
package testfixture

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/orpheus-agents/orpheus/internal/operatorfile"
	"github.com/orpheus-agents/orpheus/internal/runauthoritytls"
)

func Check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func ServerFiles(dir, tenant string) runauthoritytls.ServerFiles {
	return runauthoritytls.ServerFiles{
		CAPath: filepath.Join(dir, tenant+"-ca.pem"), CertPath: filepath.Join(dir, tenant+"-server.pem"),
		KeyPath: filepath.Join(dir, tenant+"-server.key"), ServerName: tenant + ".core.test.invalid",
		ClientCertFile: filepath.Join(dir, tenant+"-client.pem"), ClientName: tenant + ".provider.test.invalid",
	}
}

// Provision writes distinct and short-lived synthetic credentials as root.
func Provision(t *testing.T, dir, tenant string, coreGID, providerGID int) {
	t.Helper()
	f := ServerFiles(dir, tenant)
	stamp := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: tenant + " synthetic CA"}, NotBefore: stamp.Add(-time.Hour), NotAfter: stamp.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	Check(t, err)
	raw, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	Check(t, err)
	write := func(path, kind string, data []byte, mode os.FileMode, gid int) {
		Check(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), mode))
		Check(t, os.Chown(path, 0, gid))
		Check(t, os.Chmod(path, mode))
	}
	write(f.CAPath, "CERTIFICATE", raw, 0444, 0)
	leaf := func(serial int64, path, keyPath, name string, role x509.ExtKeyUsage, gid int) {
		cert := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: stamp.Add(-time.Hour), NotAfter: stamp.Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{role}}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		Check(t, err)
		raw, err := x509.CreateCertificate(rand.Reader, cert, ca, pub, key)
		Check(t, err)
		pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
		Check(t, err)
		write(path, "CERTIFICATE", raw, 0444, 0)
		write(keyPath, "PRIVATE KEY", pkcs8, 0440, gid)
	}
	leaf(2, f.CertPath, f.KeyPath, f.ServerName, x509.ExtKeyUsageServerAuth, coreGID)
	leaf(3, f.ClientCertFile, filepath.Join(dir, tenant+"-client.key"), f.ClientName, x509.ExtKeyUsageClientAuth, providerGID)
	// Same CA, same SAN and correct EKU but a different pinned key/leaf.
	leaf(4, filepath.Join(dir, tenant+"-other-server.pem"), filepath.Join(dir, tenant+"-other-server.key"), f.ServerName, x509.ExtKeyUsageServerAuth, coreGID)
	leaf(5, filepath.Join(dir, tenant+"-other-client.pem"), filepath.Join(dir, tenant+"-other-client.key"), f.ClientName, x509.ExtKeyUsageClientAuth, providerGID)
}

func ClientConfig(t *testing.T, dir, tenant string, gid int) *tls.Config {
	t.Helper()
	f := ServerFiles(dir, tenant)
	ca, err := operatorfile.ReadCredential(f.CAPath, gid, true)
	Check(t, err)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("fixture CA rejected")
	}
	leaf, err := operatorfile.ReadCredential(f.CertPath, gid, true)
	Check(t, err)
	pinned, _ := pem.Decode(leaf)
	pair := ClientPair(t, dir, tenant+"-client", gid)
	return &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, RootCAs: roots,
		ServerName: f.ServerName, NextProtos: []string{runauthoritytls.ALPN}, Certificates: []tls.Certificate{pair},
		VerifyConnection: func(state tls.ConnectionState) error {
			if state.NegotiatedProtocol != runauthoritytls.ALPN || len(state.PeerCertificates) != 1 ||
				!bytes.Equal(state.PeerCertificates[0].Raw, pinned.Bytes) {
				return errors.New("test peer did not prove exact pinned identity")
			}
			return nil
		},
	}
}

func ClientPair(t *testing.T, dir, base string, gid int) tls.Certificate {
	t.Helper()
	cert, err := operatorfile.ReadCredential(filepath.Join(dir, base+".pem"), gid, true)
	Check(t, err)
	key, err := operatorfile.ReadCredential(filepath.Join(dir, base+".key"), gid, false)
	Check(t, err)
	defer clear(key)
	pair, err := tls.X509KeyPair(cert, key)
	Check(t, err)
	return pair
}

// Transport never resolves a hostname or sends any HTTP before explicit TLS.
func Transport(t *testing.T, config *tls.Config, path string) *http.Transport {
	t.Helper()
	reject := func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("only TLS over the fixture socket is allowed")
	}
	transport := &http.Transport{
		DialContext: reject, DisableKeepAlives: true,
		DialTLSContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if addr != net.JoinHostPort(config.ServerName, "443") {
				return nil, errors.New("unexpected test TLS hostname")
			}
			raw, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
			if err != nil {
				return nil, err
			}
			conn := tls.Client(raw, config)
			if err := conn.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			return conn, nil
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	return transport
}
