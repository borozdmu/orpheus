//go:build authorityfixture

package runauthoritytls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"
)

// The actual OpenSSL client uses a synthetic CA and sends a request only after
// authenticating the server and matching its pin. The permitted explicit root
// case remains covered even if OpenSSL changes when it automatically adds CA.
const pinnedPythonClient = `
import hashlib
import hmac
import http.client
from pathlib import Path
import socket
import ssl

server_name = 'tenant.core.test.invalid'
server_der = ssl.PEM_cert_to_DER_cert(Path('server.pem').read_text(encoding='ascii'))
server_pin = hashlib.sha256(server_der).digest()
for client_file in ('client.pem', 'client-with-root.pem'):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.options |= ssl.OP_NO_TICKET
    ctx.hostname_checks_common_name = False
    ctx.set_alpn_protocols(['http/1.1'])
    ctx.load_verify_locations(cadata=Path('ca.pem').read_text(encoding='ascii'))
    ctx.load_cert_chain(client_file, 'client.key')
    with socket.socket(socket.AF_UNIX) as raw:
        raw.settimeout(4)
        raw.connect('authority.sock')
        with ctx.wrap_socket(raw, server_hostname=server_name) as conn:
            if (conn.selected_alpn_protocol() != 'http/1.1'
                    or conn.getpeercert().get('subjectAltName') != (('DNS', server_name),)
                    or not hmac.compare_digest(server_pin, hashlib.sha256(conn.getpeercert(binary_form=True)).digest())):
                raise RuntimeError('synthetic server TLS identity mismatch')
            conn.sendall(b'GET /synthetic HTTP/1.1\r\nHost: tenant.core.test.invalid\r\nConnection: close\r\n\r\n')
            response = http.client.HTTPResponse(conn)
            response.begin()
            if response.status != 204 or response.read():
                raise RuntimeError('synthetic HTTPS response mismatch')
`

func TestPinnedPythonClientTLS(t *testing.T) {
	const serverName, clientName = "tenant.core.test.invalid", "tenant.provider.test.invalid"
	ca, caKey, caPEM, _ := issueTLSFixtureCert(t, 1, nil, nil, "synthetic private CA")
	_, _, serverPEM, serverKey := issueTLSFixtureCert(t, 2, ca, caKey, serverName, x509.ExtKeyUsageServerAuth)
	_, _, clientPEM, clientKey := issueTLSFixtureCert(t, 3, ca, caKey, clientName, x509.ExtKeyUsageClientAuth)
	config, _, err := serverConfig(serverName, clientName, caPEM, serverPEM, serverKey, clientPEM)
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir()) // Keep the relative AF_UNIX name short on every OS.
	for name, raw := range map[string][]byte{
		"ca.pem": caPEM, "server.pem": serverPEM, "client.pem": clientPEM, "client.key": clientKey,
		"client-with-root.pem": append(append([]byte(nil), clientPEM...), caPEM...),
	} {
		if err := os.WriteFile(name, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.Listen("unix", "authority.sock")
	if err != nil {
		t.Fatal(err)
	}
	var requests, withRoot atomic.Int32
	server := &http.Server{ReadHeaderTimeout: 2 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || !r.TLS.HandshakeComplete || r.Method != http.MethodGet || r.URL.Path != "/synthetic" {
			t.Error("an unexpected request reached the synthetic authority")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		requests.Add(1)
		if len(r.TLS.PeerCertificates) == 2 {
			withRoot.Add(1)
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	done := make(chan error, 1)
	go func() { done <- server.Serve(tls.NewListener(listener, config)) }()
	t.Cleanup(func() {
		_ = server.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-I", "-B", "-c", pinnedPythonClient)
	cmd.Env = []string{}
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("synthetic Python TLS client: %v\n%s", err, output)
	}
	if requests.Load() != 2 || withRoot.Load() == 0 {
		t.Fatalf("expected two authenticated requests and at least one pinned-root chain; got requests=%d root=%d", requests.Load(), withRoot.Load())
	}
}
