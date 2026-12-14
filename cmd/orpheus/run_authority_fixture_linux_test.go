//go:build linux && authorityfixture

package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/orpheus-agents/orpheus/internal/runauthoritytls/testfixture"

	"golang.org/x/sys/unix"
)

const (
	fixtureCoreUID = 58700
	fixtureCoreGID = 58700
	fixtureUIDA    = 58701
	fixtureUIDB    = 58702
	fixtureGIDA    = 58711
	fixtureGIDB    = 58712
	fixtureNameA   = "run-authority-a"
	fixtureNameB   = "run-authority-b"
)

func authorityFixtureCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func authorityFixtureDir(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Fatal("mandatory authority fixture requires root on a disposable Linux runner")
	}
	// /tmp is not a trusted ancestor. All filesystem mutations as root are
	// restricted to this newly created directory under a protected hierarchy.
	dir, err := os.MkdirTemp("/var/lib", "orpheus-authority-ci.")
	authorityFixtureCheck(t, err)
	t.Cleanup(func() { authorityFixtureCheck(t, os.RemoveAll(dir)) })
	authorityFixtureCheck(t, os.Chmod(dir, 0755))
	return dir
}

func authorityFixtureSocket(t *testing.T, name string, listen bool, uid, gid, mode int) *os.File {
	t.Helper()
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	authorityFixtureCheck(t, err)
	f := os.NewFile(uintptr(fd), name)
	t.Cleanup(func() { _ = f.Close() })
	authorityFixtureCheck(t, unix.Bind(fd, &unix.SockaddrUnix{Name: name}))
	if listen {
		authorityFixtureCheck(t, unix.Listen(fd, 16))
	}
	if filepath.IsAbs(name) {
		authorityFixtureCheck(t, unix.Chown(name, uid, gid))
		authorityFixtureCheck(t, unix.Chmod(name, uint32(mode)))
		var st unix.Stat_t
		authorityFixtureCheck(t, unix.Lstat(name, &st))
		if st.Uid != uint32(uid) || st.Gid != uint32(gid) || st.Mode != unix.S_IFSOCK|uint32(mode) || st.Nlink != 1 {
			t.Fatal("fixture did not establish requested kernel pathname identity")
		}
	}
	return f
}

func authorityFixtureACL(t *testing.T, path string) {
	t.Helper()
	// Linux POSIX ACL xattr v2: owner rw, group rw, a named group r,
	// mask rw, other none. This is an extended ACL without a mode change.
	acl := binary.LittleEndian.AppendUint32(nil, 2)
	for _, entry := range [][3]uint32{{1, 6, ^uint32(0)}, {4, 6, ^uint32(0)}, {8, 4, fixtureGIDB}, {16, 6, ^uint32(0)}, {32, 0, ^uint32(0)}} {
		acl = binary.LittleEndian.AppendUint16(acl, uint16(entry[0]))
		acl = binary.LittleEndian.AppendUint16(acl, uint16(entry[1]))
		acl = binary.LittleEndian.AppendUint32(acl, entry[2])
	}
	authorityFixtureCheck(t, unix.Setxattr(path, "system.posix_acl_access", acl, 0))
	size, err := unix.Getxattr(path, "system.posix_acl_access", nil)
	authorityFixtureCheck(t, err)
	var st unix.Stat_t
	authorityFixtureCheck(t, unix.Lstat(path, &st))
	if size != len(acl) || st.Mode != unix.S_IFSOCK|0660 || st.Uid != 0 || st.Gid != fixtureGIDA {
		t.Fatal("fixture did not establish ACL independently of validated metadata")
	}
}

func authorityFixtureCommand(t *testing.T, dir, action string, uid, gid uint32, groups []uint32, files []*os.File, args ...string) *exec.Cmd {
	t.Helper()
	self, err := os.Executable()
	authorityFixtureCheck(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, self, append([]string{"-test.run=^TestAuthorityFixtureProcess$", "-test.v", "--", action, strconv.Itoa(int(uid)), strconv.Itoa(int(gid))}, args...)...)
	cmd.ExtraFiles = files
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "TMPDIR=/tmp"}
	if action == "signed" {
		for _, entry := range os.Environ() {
			key, _, _ := strings.Cut(entry, "=")
			if strings.HasPrefix(key, "ORPHEUS_TEST_SCHEDULE_") || key == "ORPHEUS_SCHEDULE_PRIVATE_GIDS" || key == "TEST_DATABASE_URL" {
				cmd.Env = append(cmd.Env, entry)
			}
		}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: groups}, Pdeathsig: syscall.SIGKILL}
	return cmd
}

func authorityFixtureChild(t *testing.T, dir, action string, uid, gid uint32, groups []uint32, files []*os.File, args ...string) {
	t.Helper()
	cmd := authorityFixtureCommand(t, dir, action, uid, gid, groups, files, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fixture child %s failed: %v\n%s", action, err, out)
	}
	if !strings.Contains(string(out), "--- PASS: TestAuthorityFixtureProcess") {
		t.Fatal("fixture child did not execute its test")
	}
}

func TestRunAuthorityLinuxActivation(t *testing.T) {
	dir := authorityFixtureDir(t)
	a, b := filepath.Join(dir, "a.sock"), filepath.Join(dir, "b.sock")
	fa := authorityFixtureSocket(t, a, true, 0, fixtureGIDA, 0660)
	fb := authorityFixtureSocket(t, b, true, 0, fixtureGIDB, 0660)
	t.Run("two-tenants", func(t *testing.T) {
		// Connect as each tenant before Core starts accepting: own socket
		// succeeds; the other path must fail with kernel EACCES, not HTTP.
		authorityFixtureChild(t, dir, "probe", fixtureUIDA, fixtureGIDA, nil, nil, a, b)
		authorityFixtureChild(t, dir, "probe", fixtureUIDB, fixtureGIDB, nil, nil, b, a)
		authorityFixtureChild(t, dir, "serve", fixtureCoreUID, fixtureCoreGID, []uint32{fixtureGIDA, fixtureGIDB}, []*os.File{fb, fa}, a, b)
	})

	for _, kind := range []string{"root-process", "wrong-pid", "wrong-count", "wrong-name", "duplicate-name", "wrong-owner", "wrong-mode", "wrong-gid", "symlink", "acl", "non-listening", "abstract", "replaced-fd", "missing-path", "replaced-path"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(dir, kind+".sock")
			uid, owner, gid, mode := uint32(fixtureCoreUID), 0, fixtureGIDA, 0660
			switch kind {
			case "root-process":
				uid = 0
			case "wrong-owner":
				owner = fixtureUIDA
			case "wrong-mode":
				mode = 0666
			case "wrong-gid":
				gid = fixtureGIDB
			}
			f := authorityFixtureSocket(t, path, kind != "non-listening", owner, gid, mode)
			switch kind {
			case "symlink":
				authorityFixtureCheck(t, unix.Unlink(path))
				authorityFixtureCheck(t, unix.Symlink(a, path))
			case "acl":
				authorityFixtureACL(t, path)
			case "abstract":
				f = authorityFixtureSocket(t, "@"+filepath.Base(dir), true, 0, 0, 0)
			case "replaced-fd":
				f = fb
			case "missing-path":
				authorityFixtureCheck(t, unix.Unlink(path))
			case "replaced-path":
				// A replacement with a different filesystem object type is
				// detectable; same-name socket rebinding is a separate gap.
				authorityFixtureCheck(t, unix.Unlink(path))
				authorityFixtureCheck(t, os.WriteFile(path, nil, 0660))
				authorityFixtureCheck(t, unix.Chown(path, 0, fixtureGIDA))
				authorityFixtureCheck(t, unix.Chmod(path, 0660))
			}
			authorityFixtureChild(t, dir, "reject", uid, fixtureCoreGID, nil, []*os.File{f, fb}, path, kind)
		})
	}
}

func TestRunAuthorityLinuxSignedPostgres(t *testing.T) {
	dir := authorityFixtureDir(t)
	binary := os.Getenv("ORPHEUS_AUTHORITY_SIGNED_TEST_BINARY")
	uid, err := strconv.ParseUint(os.Getenv("ORPHEUS_AUTHORITY_SIGNED_UID"), 10, 32)
	authorityFixtureCheck(t, err)
	gid, err := strconv.ParseUint(os.Getenv("ORPHEUS_TEST_SCHEDULE_GID"), 10, 32)
	authorityFixtureCheck(t, err)
	if !filepath.IsAbs(binary) || uid == 0 || gid == 0 {
		t.Fatal("signed test requires an absolute test executable and non-root schedule fixture identity")
	}
	var groups []uint32
	for _, value := range strings.Split(os.Getenv("ORPHEUS_TEST_SCHEDULE_GROUPS"), ",") {
		gid, err := strconv.ParseUint(value, 10, 32)
		authorityFixtureCheck(t, err)
		if gid == 0 {
			t.Fatal("signed test supplementary groups must exclude root")
		}
		groups = append(groups, uint32(gid))
	}
	if uid == fixtureUIDA || gid == fixtureGIDA || slices.Contains(groups, fixtureGIDA) {
		t.Fatal("Core and Provider fixture identities must not share group access")
	}
	dbURL, err := url.Parse(os.Getenv("TEST_DATABASE_URL"))
	authorityFixtureCheck(t, err)
	if dbURL.Scheme != "postgres" || dbURL.Hostname() != "127.0.0.1" || dbURL.Path != "/orpheus_test" || dbURL.RawQuery != "" {
		t.Fatal("signed fixture requires disposable loopback PostgreSQL")
	}
	path := filepath.Join(dir, "signed.sock")
	f := authorityFixtureSocket(t, path, true, 0, fixtureGIDA, 0660)
	foreign := authorityFixtureSocket(t, filepath.Join(dir, "foreign.sock"), true, 0, fixtureGIDA, 0660)
	for _, tenant := range []string{"signed", "foreign"} {
		testfixture.Provision(t, dir, tenant, int(gid), fixtureGIDA)
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	authorityFixtureCheck(t, err)
	providerFile, coreFile := os.NewFile(uintptr(pair[0]), "provider-fixture-ipc"), os.NewFile(uintptr(pair[1]), "core-fixture-ipc")
	defer func() { _ = providerFile.Close(); _ = coreFile.Close() }()
	provider := authorityFixtureCommand(t, dir, "signed-provider", fixtureUIDA, fixtureGIDA, nil, []*os.File{providerFile}, path, "")
	var providerOutput strings.Builder
	provider.Stdout, provider.Stderr = &providerOutput, &providerOutput
	authorityFixtureCheck(t, provider.Start())
	t.Cleanup(func() { _ = provider.Process.Kill(); _ = provider.Wait() })
	_ = providerFile.Close()
	authorityFixtureChild(t, dir, "signed", uint32(uid), uint32(gid), groups, []*os.File{f, foreign, coreFile}, path, binary)
	_ = coreFile.Close()
	if err := provider.Wait(); err != nil || !strings.Contains(providerOutput.String(), "--- PASS: TestAuthorityFixtureProcess") {
		t.Fatalf("signed Provider fixture failed: %v\n%s", err, providerOutput.String())
	}
}

func TestAuthorityFixtureProcess(t *testing.T) {
	args := slices.Clone(os.Args[slices.Index(os.Args, "--")+1:])
	if !slices.Contains(os.Args, "--") || len(args) != 5 {
		t.Fatal("must be invoked as a fixture subprocess")
	}
	action, uid, gid, path, arg := args[0], args[1], args[2], args[3], args[4]
	if strconv.Itoa(os.Getuid()) != uid || strconv.Itoa(os.Geteuid()) != uid || strconv.Itoa(os.Getgid()) != gid || strconv.Itoa(os.Getegid()) != gid {
		t.Fatal("unexpected kernel UID or GID")
	}
	if action != "signed" && action != "serve" {
		groups, err := os.Getgroups()
		authorityFixtureCheck(t, err)
		if len(groups) != 0 {
			t.Fatal("unexpected supplementary group access")
		}
	}
	if action == "probe" {
		conn, err := net.DialTimeout("unix", path, time.Second)
		authorityFixtureCheck(t, err)
		_ = conn.Close()
		conn, err = net.DialTimeout("unix", arg, time.Second)
		if err == nil {
			_ = conn.Close()
		}
		if !errors.Is(err, unix.EACCES) {
			t.Fatalf("foreign tenant must receive kernel EACCES, got %v", err)
		}
		return
	}

	if action == "signed-provider" {
		authorityFixtureSignedProvider(t, filepath.Dir(path))
		return
	}
	if strings.HasPrefix(action, "tls-") {
		authorityFixtureTLSProcess(t, action, path, arg)
		return
	}

	// The child knows its own actual PID only after exec; Go ExtraFiles
	// duplicates the supervisor's actual descriptors into child fd 3/4.
	pid, count, names := strconv.Itoa(os.Getpid()), "2", fixtureNameB+":"+fixtureNameA
	if action == "reject" {
		names = fixtureNameA + ":" + fixtureNameB
		switch arg {
		case "wrong-pid":
			pid = strconv.Itoa(os.Getppid())
		case "wrong-count":
			count = "1"
		case "wrong-name":
			names = "other:" + fixtureNameB
		case "duplicate-name":
			names = fixtureNameA + ":" + fixtureNameA
		}
	} else if action == "signed" {
		count, names = "2", fixtureNameA+":"+fixtureNameB
	}
	t.Setenv("LISTEN_PID", pid)
	t.Setenv("LISTEN_FDS", count)
	t.Setenv("LISTEN_FDNAMES", names)
	aGID := strconv.Itoa(fixtureGIDA)
	a, err := runAuthorityListener(runAuthoritySettings{SocketPath: path, SocketGID: aGID, SocketFDName: fixtureNameA})
	if a != nil {
		defer func() { _ = a.Close() }()
	}
	switch action {
	case "reject":
		if err == nil || a != nil {
			t.Fatal("production listener accepted invalid activation")
		}
	case "serve":
		authorityFixtureCheck(t, err)
		b, err := runAuthorityListener(runAuthoritySettings{SocketPath: arg, SocketGID: strconv.Itoa(fixtureGIDB), SocketFDName: fixtureNameB})
		authorityFixtureCheck(t, err)
		defer func() { _ = b.Close() }()
		// Closing Core's copy forces its Accept to stop; supervisor copies
		// intentionally remain open but may not serve requests.
		transport := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{}
			switch addr {
			case "a:80":
				return d.DialContext(ctx, "unix", path)
			case "b:80":
				return d.DialContext(ctx, "unix", arg)
			default:
				return d.DialContext(ctx, network, addr)
			}
		}}
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		defer transport.CloseIdleConnections()
		exerciseTenantAuthorityFailure(t, a, b, client, "http://a", "http://b", a.Close)
	case "signed":
		authorityFixtureCheck(t, err)
		foreignPath := filepath.Join(filepath.Dir(path), "foreign.sock")
		b, err := runAuthorityListener(runAuthoritySettings{SocketPath: foreignPath, SocketGID: aGID, SocketFDName: fixtureNameB})
		authorityFixtureCheck(t, err)
		defer func() { _ = b.Close() }()
		file, err := a.(*net.UnixListener).File()
		authorityFixtureCheck(t, err)
		defer func() { _ = file.Close() }()
		foreignFile, err := b.(*net.UnixListener).File()
		authorityFixtureCheck(t, err)
		defer func() { _ = foreignFile.Close() }()
		ipc := os.NewFile(5, "signed-fixture-ipc")
		defer func() { _ = ipc.Close() }()
		cmd := exec.CommandContext(t.Context(), arg, "-test.run=^TestScheduleAdmissionRealAnchorAndPostgres$", "-test.v")
		cmd.ExtraFiles = []*os.File{file, foreignFile, ipc}
		cmd.Env = append(os.Environ(), "ORPHEUS_TEST_VALIDATED_AUTHORITY_SOCKET="+path)
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestScheduleAdmissionRealAnchorAndPostgres") {
			t.Fatalf("signed PostgreSQL fixture did not pass: %v\n%s", err, out)
		}
	default:
		t.Fatal("unknown fixture action")
	}
}

func TestRunAuthorityLinuxMutualTLS(t *testing.T) {
	dir := authorityFixtureDir(t)
	path := filepath.Join(dir, "tls.sock")
	f := authorityFixtureSocket(t, path, true, 0, fixtureGIDA, 0660)
	testfixture.Provision(t, dir, "tls", fixtureCoreGID, fixtureGIDA)
	serve := func(f *os.File, action string, assertions func()) {
		t.Helper()
		stopR, stopW, err := os.Pipe()
		authorityFixtureCheck(t, err)
		defer func() { _ = stopR.Close(); _ = stopW.Close() }()
		cmd := authorityFixtureCommand(t, dir, action, fixtureCoreUID, fixtureCoreGID, nil, []*os.File{f, stopR}, path, "")
		var output strings.Builder
		cmd.Stdout, cmd.Stderr = &output, &output
		authorityFixtureCheck(t, cmd.Start())
		defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
		assertions()
		_ = stopW.Close()
		if err := cmd.Wait(); err != nil || !strings.Contains(output.String(), "--- PASS: TestAuthorityFixtureProcess") {
			t.Fatalf("TLS fixture Core failed: %v\n%s", err, output.String())
		}
	}
	serve(f, "tls-core", func() {
		for _, tc := range []string{"good", "wrong-client", "missing-client", "wrong-ca", "missing-alpn", "wrong-sni", "wrong-path", "tls12", "plaintext"} {
			t.Run(tc, func(t *testing.T) {
				authorityFixtureChild(t, dir, "tls-client", fixtureUIDA, fixtureGIDA, nil, nil, path, tc)
			})
		}
	})

	// Exercise production occurrence wrapping of an inherited Unix socket. A
	// different process UID with the same socket/key group and valid TLS
	// certificate must fail before HTTP, without stopping the listener.
	serve(f, "tls-occurrence-core", func() {
		for _, tc := range []string{"wrong-uid", "wrong-client", "missing-client", "plaintext", "good"} {
			t.Run("occurrence-"+tc, func(t *testing.T) {
				uid := uint32(fixtureUIDA)
				if tc == "wrong-uid" {
					uid = fixtureUIDB
				}
				authorityFixtureChild(t, dir, "tls-client", uid, fixtureGIDA, nil, nil, path, tc)
			})
		}
	})

	// Keep the old inherited descriptor, but place a different listener at
	// the same name with identical trusted-looking filesystem metadata. Its
	// alternative leaf has the correct issuer and SAN, but is not pinned.
	// The authenticated client must reject it without sending an HTTP request.
	authorityFixtureCheck(t, unix.Unlink(path))
	rebound := authorityFixtureSocket(t, path, true, 0, fixtureGIDA, 0660)
	serve(f, "tls-stale", func() {
		serve(rebound, "tls-rebound", func() {
			authorityFixtureChild(t, dir, "tls-client", fixtureUIDA, fixtureGIDA, nil, nil, path, "rebound")
		})
	})
	serve(f, "tls-occurrence-stale", func() {
		serve(rebound, "tls-occurrence-rebound", func() {
			authorityFixtureChild(t, dir, "tls-client", fixtureUIDA, fixtureGIDA, nil, nil, path, "rebound")
		})
	})
}

func authorityFixtureTLSProcess(t *testing.T, action, path, arg string) {
	t.Helper()
	dir := filepath.Dir(path)
	if action == "tls-client" {
		gid := os.Getegid()
		config := testfixture.ClientConfig(t, dir, "tls", gid)
		if _, err := os.ReadFile(testfixture.ServerFiles(dir, "tls").KeyPath); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("Provider unexpectedly can access the Core private key: %v", err)
		}
		switch arg {
		case "plaintext":
			// No secret, authorization header, or real run data: verify that
			// normal HTTP framing cannot reach the authority handler.
			raw, err := net.DialTimeout("unix", path, time.Second)
			authorityFixtureCheck(t, err)
			defer func() { _ = raw.Close() }()
			authorityFixtureCheck(t, raw.SetDeadline(time.Now().Add(time.Second)))
			_, err = io.WriteString(raw, "GET /synthetic HTTP/1.1\r\nHost: synthetic\r\nConnection: close\r\n\r\n")
			authorityFixtureCheck(t, err)
			// The standard library may emit a fixed 400 for plaintext on a
			// TLS port. Handler count in Core must remain unchanged.
			_, _ = io.Copy(io.Discard, raw)
			return
		case "wrong-client":
			config.Certificates = []tls.Certificate{testfixture.ClientPair(t, dir, "tls-other-client", gid)}
		case "missing-client":
			config.Certificates = nil
		case "wrong-ca":
			config.RootCAs = x509.NewCertPool()
		case "missing-alpn":
			config.NextProtos = nil
		case "wrong-sni":
			config.ServerName = "wrong.core.test.invalid"
		case "wrong-path":
			path = filepath.Join(dir, "absent.sock")
		case "tls12":
			config.MinVersion, config.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
		}
		client := &http.Client{Transport: testfixture.Transport(t, config, path), Timeout: 3 * time.Second}
		res, err := client.Post("https://"+config.ServerName+"/synthetic", "application/json", strings.NewReader(`{"synthetic":"never send before peer TLS"}`))
		if res != nil {
			_ = res.Body.Close()
		}
		if arg == "good" {
			authorityFixtureCheck(t, err)
			if res.StatusCode != http.StatusNoContent {
				t.Fatal("correct tenant TLS did not reach HTTP")
			}
		} else if err == nil {
			t.Fatal("invalid TLS attempt received an application response")
		}
		return
	}
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
	t.Setenv("LISTEN_FDS", "1")
	t.Setenv("LISTEN_FDNAMES", fixtureNameA)
	listener, err := runAuthorityListener(runAuthoritySettings{SocketPath: path, SocketGID: strconv.Itoa(fixtureGIDA), SocketFDName: fixtureNameA})
	authorityFixtureCheck(t, err)
	defer func() { _ = listener.Close() }()
	f := testfixture.ServerFiles(dir, "tls")
	if _, err := os.ReadFile(filepath.Join(dir, "tls-client.key")); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Core unexpectedly can access the Provider private key: %v", err)
	}
	if strings.HasSuffix(action, "-rebound") {
		f.CertPath = filepath.Join(dir, "tls-other-server.pem")
		f.KeyPath = filepath.Join(dir, "tls-other-server.key")
	}
	settings := runAuthoritySettings{SocketPath: path, SocketGID: strconv.Itoa(fixtureGIDA), SocketFDName: fixtureNameA,
		RequestKey: strings.Repeat("12", 32), ResponseKey: strings.Repeat("22", 32), TLS: f}
	approved := inspectRunAuthority(map[string]tenantSettings{"tls": {Schedule: &tenantScheduleSettings{RunAuthority: &settings}}}, nil, strconv.Itoa(fixtureCoreGID))["tls"]
	if approved == nil || !approved.valid || approved.tls == nil {
		t.Fatal("valid root-owned TLS configuration refused")
	}
	var received atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		received.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	var private *privateServer
	if strings.HasPrefix(action, "tls-occurrence-") {
		private = newOccurrencePrivateServer("tls", listener, fixtureUIDA, approved.tls, handler)
	} else {
		private = newRunAuthorityServer("tls", listener, approved.tls, nil, approved.request, approved.response)
		private.server.Handler = handler
	}
	done := make(chan error, 1)
	go func() { done <- private.server.Serve(private.listener) }()
	stop := os.NewFile(4, "stop")
	defer func() { _ = stop.Close() }()
	if _, err := stop.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("invalid stop pipe: %v", err)
	}
	authorityFixtureCheck(t, private.server.Close())
	if err := <-done; !errors.Is(err, http.ErrServerClosed) {
		t.Fatal(err)
	}
	var want int32
	if strings.HasSuffix(action, "-core") {
		want = 1
	}
	if got := received.Load(); got != want {
		t.Fatalf("received %d app requests, want %d", got, want)
	}
}

func authorityFixtureSignedProvider(t *testing.T, dir string) {
	t.Helper()
	file := os.NewFile(3, "provider-fixture-ipc")
	conn, err := net.FileConn(file)
	_ = file.Close()
	authorityFixtureCheck(t, err)
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)
	clients := make(map[string]*http.Client)
	for _, tenant := range []string{"signed", "foreign"} {
		conf := testfixture.ClientConfig(t, dir, tenant, fixtureGIDA)
		clients[conf.ServerName] = &http.Client{Transport: testfixture.Transport(t, conf, filepath.Join(dir, tenant+".sock")), Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	for {
		request, err := http.ReadRequest(reader)
		if errors.Is(err, io.EOF) {
			return
		}
		authorityFixtureCheck(t, err)
		client := clients[request.Host]
		if client == nil || request.URL.Path != "/internal/v1/run-authority/resolve" {
			t.Fatal("unknown synthetic request route")
		}
		request.RequestURI, request.URL.Scheme, request.URL.Host = "", "https", request.Host
		response, err := client.Do(request)
		authorityFixtureCheck(t, err)
		err = response.Write(conn)
		_ = response.Body.Close()
		authorityFixtureCheck(t, err)
	}
}
