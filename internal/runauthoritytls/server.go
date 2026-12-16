// Package runauthoritytls authenticates a dedicated Core/Provider pair before
// HTTP on the local authority socket. It does not replace the message MACs.
package runauthoritytls

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"net"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/orpheus-agents/orpheus/internal/operatorfile"
)

const ALPN = "http/1.1"

var errInvalid = errors.New("invalid run authority TLS credentials or identity")

type ServerFiles struct {
	CAPath         string `json:"ca_path"`
	CertPath       string `json:"cert_path"`
	KeyPath        string `json:"key_path"`
	ServerName     string `json:"server_name"`
	ClientName     string `json:"client_name"`
	ClientCertFile string `json:"client_cert_file"`
}

func (f ServerFiles) Paths() []string {
	return []string{f.CAPath, f.CertPath, f.KeyPath, f.ClientCertFile}
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func dnsName(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") || net.ParseIP(s) != nil {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func (f ServerFiles) Valid() bool {
	if !dnsName(f.ServerName) || !dnsName(f.ClientName) || f.ServerName == f.ClientName {
		return false
	}
	for _, p := range f.Paths() {
		if !filepath.IsAbs(p) || p == "/" || filepath.Clean(p) != p || strings.ContainsRune(p, 0) {
			return false
		}
	}
	return true
}

// ReadServer pins the validated files in memory. Root enrollment (including
// coordinated cert rotation) takes effect on restart. The digests allow the
// caller to reject accidental reuse across tenants and certificate roles.
func ReadServer(f ServerFiles, gid int) (*tls.Config, [][32]byte, error) {
	cfg, identities, _, err := ReadServerWithMaterial(f, gid)
	return cfg, identities, err
}

// ReadServerWithMaterial also identifies the exact protected bytes from which
// the server config was built. The stamp is internal and must not be logged.
func ReadServerWithMaterial(f ServerFiles, gid int) (*tls.Config, [][32]byte, [32]byte, error) {
	if !f.Valid() {
		return nil, nil, [32]byte{}, errInvalid
	}
	ca, err := operatorfile.ReadCredential(f.CAPath, gid, true)
	if err != nil {
		return nil, nil, [32]byte{}, errInvalid
	}
	cert, err := operatorfile.ReadCredential(f.CertPath, gid, true)
	if err != nil {
		return nil, nil, [32]byte{}, errInvalid
	}
	key, err := operatorfile.ReadCredential(f.KeyPath, gid, false)
	if err != nil {
		return nil, nil, [32]byte{}, errInvalid
	}
	defer clear(key)
	client, err := operatorfile.ReadCredential(f.ClientCertFile, gid, true)
	if err != nil {
		return nil, nil, [32]byte{}, errInvalid
	}
	cfg, identities, err := serverConfig(f.ServerName, f.ClientName, ca, cert, key, client)
	if err != nil {
		return nil, nil, [32]byte{}, err
	}
	digest := sha256.New()
	for _, pem := range [][]byte{ca, cert, key, client} {
		sum := sha256.Sum256(pem)
		_, _ = digest.Write(sum[:])
	}
	return cfg, identities, [32]byte(digest.Sum(nil)), nil
}

func serverConfig(serverName, clientName string, caPEM, serverPEM, keyPEM, clientPEM []byte) (*tls.Config, [][32]byte, error) {
	ca := oneCertificate(caPEM)
	server := oneCertificate(serverPEM)
	client := oneCertificate(clientPEM)
	if ca == nil || !ca.BasicConstraintsValid || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 ||
		!bytes.Equal(ca.RawIssuer, ca.RawSubject) || ca.CheckSignatureFrom(ca) != nil {
		return nil, nil, errInvalid
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if !verifyLeaf(server, serverName, roots, x509.ExtKeyUsageServerAuth) || !verifyLeaf(client, clientName, roots, x509.ExtKeyUsageClientAuth) {
		return nil, nil, errInvalid
	}
	keyBlock := onePEMBlock(keyPEM)
	if keyBlock == nil {
		return nil, nil, errInvalid
	}
	defer clear(keyBlock.Bytes)
	if keyBlock.Type != "PRIVATE KEY" && keyBlock.Type != "EC PRIVATE KEY" && keyBlock.Type != "RSA PRIVATE KEY" {
		return nil, nil, errInvalid
	}
	pair, err := tls.X509KeyPair(serverPEM, keyPEM)
	if err != nil {
		return nil, nil, errInvalid
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{pair}, ClientCAs: roots,
		ClientAuth: tls.RequireAndVerifyClientCert, NextProtos: []string{ALPN},
		SessionTicketsDisabled: true,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName != serverName || !slices.Contains(hello.SupportedProtos, ALPN) {
				return nil, errInvalid
			}
			return nil, nil
		},
		VerifyConnection: func(state tls.ConnectionState) error {
			peers := state.PeerCertificates
			if state.NegotiatedProtocol != ALPN || len(peers) == 0 || len(peers) > 2 ||
				!bytes.Equal(peers[0].Raw, client.Raw) || len(state.VerifiedChains) != 1 || len(state.VerifiedChains[0]) != 2 {
				return errInvalid
			}
			// OpenSSL can include the trusted root even with a leaf-only PEM.
			// Accept only the same pinned CA, not an intermediate or extra root.
			if (len(peers) == 2 && !bytes.Equal(peers[1].Raw, ca.Raw)) ||
				!bytes.Equal(state.VerifiedChains[0][1].Raw, ca.Raw) {
				return errInvalid
			}
			return nil
		},
	}, [][32]byte{sha256.Sum256(ca.RawSubjectPublicKeyInfo), sha256.Sum256(server.RawSubjectPublicKeyInfo), sha256.Sum256(client.RawSubjectPublicKeyInfo)}, nil
}

func onePEMBlock(raw []byte) *pem.Block {
	raw = bytes.TrimSpace(raw)
	prefix := []byte("-----BEGIN ")
	if !bytes.HasPrefix(raw, prefix) || bytes.Count(raw, prefix) != 1 {
		return nil
	}
	block, rest := pem.Decode(raw)
	if block == nil || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil
	}
	return block
}

func oneCertificate(raw []byte) *x509.Certificate {
	block := onePEMBlock(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	cert, _ := x509.ParseCertificate(block.Bytes)
	return cert
}

func singleDNSName(cert *x509.Certificate, name string) bool {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) { // subjectAltName
			var names []asn1.RawValue
			rest, err := asn1.Unmarshal(ext.Value, &names)
			return err == nil && len(rest) == 0 && len(names) == 1 && names[0].Class == asn1.ClassContextSpecific &&
				names[0].Tag == 2 && !names[0].IsCompound && string(names[0].Bytes) == name // dNSName
		}
	}
	return false
}

func verifyLeaf(cert *x509.Certificate, name string, roots *x509.CertPool, role x509.ExtKeyUsage) bool {
	if cert == nil || cert.IsCA || cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 || cert.KeyUsage&x509.KeyUsageCertSign != 0 ||
		!singleDNSName(cert, name) ||
		!slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{role}) || len(cert.UnknownExtKeyUsage) != 0 {
		return false
	}
	chains, err := cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: name, KeyUsages: []x509.ExtKeyUsage{role}})
	return err == nil && len(chains) == 1 && len(chains[0]) == 2
}
