//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/orpheus-agents/orpheus/internal/config"
	"golang.org/x/sys/unix"
)

func TestScheduleConsumerRefusalIsUnsigned(t *testing.T) {
	a := &consumerApproval{pin: consumerPin{CallerUID: 123, CallerGID: 456, Installation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Route: consumerRoute{Connector: "telegram"}}, request: [32]byte{1}, response: [32]byte{2}}
	q := consumerChallenge{Schema: consumerSchema, Service: "core", RequestID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", Nonce: strings.Repeat("1", 64), ParentNonce: strings.Repeat("2", 64), Connector: "telegram"}
	body, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name            string
		caller          unix.Ucred
		current         []bool
		raw             []byte
		want, liveCalls int
	}{
		{"matching", unix.Ucred{Pid: 1, Uid: 123, Gid: 456}, []bool{true, true}, body, 200, 1},
		{"current changes while probing", unix.Ucred{Pid: 1, Uid: 123, Gid: 456}, []bool{true, false}, body, 503, 1},
		{"stale before probing", unix.Ucred{Pid: 1, Uid: 123, Gid: 456}, []bool{false}, body, 503, 0},
		{"wrong caller", unix.Ucred{Pid: 1, Uid: 124, Gid: 456}, nil, body, 403, 0},
		{"ambiguous JSON", unix.Ucred{Pid: 1, Uid: 123, Gid: 456}, nil, append([]byte(`{"service":"core",`), body[1:]...), 403, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, i := 0, 0
			listener := serveScheduleObservation(a, strings.Repeat("a", 64), func() bool {
				if i >= len(tc.current) {
					t.Fatal("unexpected current check")
				}
				b := tc.current[i]
				i++
				return b
			}, func(context.Context) bool { calls++; return true })
			r := httptest.NewRequest(http.MethodPost, consumerPath, bytes.NewReader(tc.raw))
			r = r.WithContext(context.WithValue(r.Context(), consumerCaller{}, tc.caller))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set(consumerRequest, hex.EncodeToString(consumerMAC(a.request, consumerRequestDomain, tc.raw)))
			w := httptest.NewRecorder()
			listener.ServeHTTP(w, r)
			if w.Code != tc.want || calls != tc.liveCalls || i != len(tc.current) {
				t.Fatalf("status=%d probes=%d current=%d", w.Code, calls, i)
			}
			proof := w.Header().Get(consumerResponse)
			if tc.want == 200 && proof != hex.EncodeToString(consumerMAC(a.response, consumerResponseDomain, w.Body.Bytes())) || tc.want != 200 && (proof != "" || w.Body.Len() != 0) {
				t.Fatal("incorrect response integrity")
			}
		})
	}
}

func TestScheduleConsumerInteractiveCatalog(t *testing.T) {
	pin := interactiveClientPin{Code: "fixture-tool", SHA256: "155d3a2fb6bdf5ad814dd3b77810bfcf847f6eaf65aaa2c9a6b8a90f026f061e"}
	for _, tc := range []struct {
		name, script string
		refs         []string
		want         bool
	}{
		{"matching", "#!/bin/sh\nexit 0\n", []string{"Z_FIXTURE", "A_FIXTURE"}, true},
		{"different hook", "#!/bin/sh\nexit 1\n", []string{"A_FIXTURE", "Z_FIXTURE"}, false},
		{"different reference", "#!/bin/sh\nexit 0\n", []string{"B_FIXTURE", "Z_FIXTURE"}, false},
		{"missing client", "", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := config.Profiles{Services: map[string]config.Service{"fixture-issuer": {}}}
			if tc.script != "" {
				p.Services[pin.Code] = config.Service{BeforeRun: &tc.script, EnvFrom: tc.refs}
			}
			if got := interactiveClientCurrent(p, "fixture-issuer", pin); got != tc.want {
				t.Fatalf("current=%t; want %t", got, tc.want)
			}
		})
	}
}

func TestScheduleConsumerListenerKeepsExactPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authority.sock")
	bind := func() *net.UnixListener {
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		l.SetUnlinkOnClose(false)
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	stat := func() unix.Stat_t {
		var st unix.Stat_t
		if err := unix.Lstat(path, &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	old := bind()
	if !listeningUnixSocket(old, stat()) {
		t.Fatal("active socket was not identified")
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	replacement := bind()
	st := stat()
	if listeningUnixSocket(old, st) || !listeningUnixSocket(replacement, st) {
		t.Fatal("rebound path accepted for previous listener")
	}
	raw, err := replacement.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var shutdownErr error
	if err := raw.Control(func(fd uintptr) { shutdownErr = unix.Shutdown(int(fd), unix.SHUT_RDWR) }); err != nil || shutdownErr != nil {
		t.Fatalf("shutdown failed: %v / %v", err, shutdownErr)
	}
	if listeningUnixSocket(replacement, st) {
		t.Fatal("shutdown listening socket accepted")
	}
}
