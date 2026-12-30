package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/orpheus-agents/orpheus/internal/agentbox"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/diagnostic"
	"github.com/orpheus-agents/orpheus/internal/httpserver"
	"github.com/orpheus-agents/orpheus/internal/migrate"
	"github.com/orpheus-agents/orpheus/internal/store"
	"github.com/orpheus-agents/orpheus/internal/worker"
	"github.com/orpheus-agents/orpheus/runpublication"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := execute(ctx, os.Args[1:], os.Stdout)
	stop()
	if code != 0 {
		os.Exit(code)
	}
}
func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "--version" {
		_, err := fmt.Fprintln(out, "orpheus 0.1.0")
		return err
	}
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		_, err := fmt.Fprintln(out, "Usage: orpheus <serve|serve-shared|worker|migrate|healthcheck|accept-run-publication|release-run-publication|generate-schedule-key|check-schedule-rollback>")
		return err
	}
	if args[0] == "accept-run-publication" || args[0] == "release-run-publication" {
		if len(args) != 2 || os.Getenv("RUN_PUBLICATIONS_DIR") == "" {
			return errors.New("run publication requires an agent and RUN_PUBLICATIONS_DIR")
		}
		root, err := os.OpenRoot(os.Getenv("RUN_PUBLICATIONS_DIR"))
		if err != nil {
			return err
		}
		defer func() { _ = root.Close() }()
		var id string
		if args[0] == "release-run-publication" {
			socket := os.Getenv("ORPHEUS_PUBLICATION_SIGNER_SOCKET")
			if socket == "" {
				return errors.New("a source signing socket is required")
			}
			id, err = runpublication.Release(root, args[1], os.Stdin, sourceSigner(ctx, socket), time.Now())
		} else {
			id, err = runpublication.Accept(root, args[1], os.Stdin, time.Now())
		}
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, id)
		return err
	}
	if args[0] == "healthcheck" {
		flags := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
		host := flags.String("host", envDefault("ORPHEUS_SYSTEM_HOST", "0.0.0.0"), "System HTTP host")
		port := flags.String("port", envDefault("ORPHEUS_SYSTEM_PORT", "9100"), "System HTTP port")
		if err := parseFlags(flags, args[1:], out); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		if err := validatePort(*port); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return errors.New("unexpected healthcheck arguments")
		}
		probeHost := *host
		switch probeHost {
		case "", "0.0.0.0":
			probeHost = "127.0.0.1"
		case "::":
			probeHost = "::1"
		}
		ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(probeHost, *port)+"/ready", nil)
		if err != nil {
			return fmt.Errorf("invalid readiness probe URL (%s)", diagnostic.Describe(err))
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return errors.New("readiness probe failed")
		}
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != 200 {
			return errors.New("service is not ready")
		}
		return nil
	}
	if args[0] == "generate-schedule-key" {
		if len(args) != 5 {
			return errors.New("generate-schedule-key requires absolute file path, numeric gid, key_id and epoch")
		}
		return generateScheduleKey(args[1], args[2], args[3], args[4], out)
	}
	if args[0] == "serve-shared" {
		if len(args) != 2 {
			return errors.New("serve-shared requires a tenant directory")
		}
		return serveShared(ctx, args[1])
	}
	operator := args[0] == "attest-counsel-isolation" || args[0] == "approve-counsel-answer"
	if operator && len(args) != 1 {
		return errors.New("unexpected approval arguments")
	}
	if !operator && args[0] != "serve" && args[0] != "worker" && args[0] != "migrate" {
		return errors.New("unknown command")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	host := flags.String("host", envDefault("ORPHEUS_HOST", "0.0.0.0"), "HTTP bind host")
	port := flags.String("port", envDefault("ORPHEUS_PORT", "8000"), "HTTP port")
	var systemHost, systemPort string
	if args[0] == "serve" {
		flags.StringVar(&systemHost, "system-host", envDefault("ORPHEUS_SYSTEM_HOST", "0.0.0.0"), "System HTTP bind host")
		flags.StringVar(&systemPort, "system-port", envDefault("ORPHEUS_SYSTEM_PORT", "9100"), "System HTTP port")
	}
	var migrationsDir string
	if args[0] == "migrate" {
		flags.StringVar(&migrationsDir, "dir", envDefault("ORPHEUS_MIGRATIONS_DIR", "migrations"), "SQL migrations directory")
	}
	if err := parseFlags(flags, args[1:], out); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if args[0] == "serve" {
		if err := validatePort(*port); err != nil {
			return err
		}
		if err := validatePort(systemPort); err != nil {
			return fmt.Errorf("system listener: %w", err)
		}
	}
	settings, err := config.Load()
	if err != nil {
		return err
	}
	if args[0] == "migrate" {
		if flags.NArg() > 1 {
			return errors.New("unexpected migration arguments")
		}
		command := "up"
		if flags.NArg() > 0 {
			command = flags.Arg(0)
		}
		if command != "up" && command != "down" && command != "reset" {
			return errors.New("migrate accepts up, down, or reset")
		}
		if err := migrate.Run(ctx, settings.DatabaseURL, command, migrationsDir); err != nil {
			return migrationFailure(err)
		}
		return nil
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	profiles, cipher, err := settings.Runtime(args[0] == "serve")
	if err != nil {
		return fmt.Errorf("invalid runtime configuration (%s)", diagnostic.Describe(err))
	}
	poolConfig, err := config.DatabasePoolConfig(settings.DatabaseURL)
	if err != nil {
		return errors.New("invalid database configuration")
	}
	if operator {
		poolConfig.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return errors.New("invalid database configuration")
	}
	defer pool.Close()
	storage := &store.Store{Pool: pool, Settings: settings, Profiles: profiles, Cipher: cipher}
	if operator {
		ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		var observer store.ReplyObserver
		socket := os.Getenv("ORPHEUS_MM_REVIEW_SIGNER_SOCKET")
		if args[0] == "attest-counsel-isolation" {
			socket = os.Getenv("ORPHEUS_MM_ISOLATION_SIGNER_SOCKET")
			observer, err = agentbox.New()
		}
		if err != nil || !filepath.IsAbs(socket) || storage.ApproveCounsel(ctx, os.Stdin, observer, sourceSigner(ctx, socket)) != nil {
			return errors.New("reply decision unavailable")
		}
		return nil
	}
	if args[0] == "worker" {
		configureWorkerSchedule(storage)
		platform, err := agentbox.New()
		if err != nil {
			return errors.New("invalid AgentBox configuration")
		}
		if err := worker.Run(ctx, storage, platform); err != nil {
			return fmt.Errorf("worker stopped: storage ownership or connectivity failed (%s)", diagnostic.Describe(err))
		}
		return nil
	}
	var private []*privateServer
	if endpoint := configureSingleTenantSchedule(storage); endpoint != nil {
		defer func() { _ = endpoint.listener.Close() }()
		private = append(private, endpoint)
	}
	streams, stopStreams := context.WithCancel(context.Background())
	defer stopStreams()
	handler, err := httpserver.Handler(storage, streams)
	if err != nil {
		return fmt.Errorf("HTTP initialization failed (%s)", diagnostic.Describe(err))
	}
	server := &http.Server{Addr: net.JoinHostPort(*host, *port), Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
	server.RegisterOnShutdown(stopStreams)
	var ready atomic.Bool
	system := &http.Server{Addr: net.JoinHostPort(systemHost, systemPort), Handler: httpserver.SystemHandler(&ready, storage.AccountLimits), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 12}
	if err := serve(ctx, server, system, &ready, private...); err != nil {
		return fmt.Errorf("HTTP server failed (%s)", diagnostic.Describe(err))
	}
	return nil
}

func migrationFailure(err error) error {
	if _, ok := errors.AsType[*migrate.LockError](err); ok {
		return fmt.Errorf("database migration failed: cannot acquire migration lock (%s)", diagnostic.Describe(err))
	}
	return fmt.Errorf("database migration failed (%s)", diagnostic.Describe(err))
}

func envDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
func validatePort(value string) error {
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("HTTP port must be between 1 and 65535")
	}
	return nil
}
