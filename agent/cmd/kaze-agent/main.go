package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/red4711/kaze/agent/internal/audit"
	"github.com/red4711/kaze/agent/internal/config"
	"github.com/red4711/kaze/agent/internal/healthcheck"
	"github.com/red4711/kaze/agent/internal/lease"
	"github.com/red4711/kaze/agent/internal/server"
	"github.com/red4711/kaze/agent/internal/ssrf"
	"github.com/red4711/kaze/agent/internal/syncer"
	"github.com/red4711/kaze/agent/internal/telemetry"
)

func main() {
	if err := run(os.Args[1:], os.Getenv); err != nil {
		fmt.Fprintf(os.Stderr, "kaze-agent: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, getenv func(string) string) error {
	cfg, err := config.Load(args, getenv)
	if err != nil {
		return err
	}

	logger := audit.New(os.Stdout)

	verifier, err := lease.NewVerifier(cfg.Ed25519PubKey)
	if err != nil {
		return err
	}
	cache := lease.NewPolicyCache(cfg.MaxCachedLeases)

	syn, err := syncer.New(syncer.Options{
		ControlPlaneURL:      cfg.ControlPlaneURL,
		NodeSyncSecret:       cfg.NodeSyncSecret,
		Interval:             cfg.SyncInterval,
		MaxStale:             cfg.MaxStale,
		KillSwitchCmd:        cfg.KillSwitchCmd,
		KillSwitchRecoverCmd: cfg.KillSwitchRecoverCmd,
		Audit:                logger,
	})
	if err != nil {
		return err
	}

	hc, err := healthcheck.New(healthcheck.Options{
		LivenessURL: cfg.HCLivenessURL,
		DriftURL:    cfg.HCDriftURL,
		Interval:    cfg.HCInterval,
		StatusProvider: func(now time.Time) healthcheck.Status {
			snap := syn.Snapshot(now)
			return healthcheck.Status{
				HasSynced:    snap.HasSynced,
				Stale:        snap.Stale,
				SyncAge:      snap.SyncAge,
				KillSwitch:   snap.KillSwitch,
				CachedLeases: cache.Count(now),
			}
		},
		Audit: logger,
	})
	if err != nil {
		return err
	}

	tel := telemetry.New(telemetry.Options{
		ControlPlaneURL: cfg.ControlPlaneURL,
		NodeSyncSecret:  cfg.NodeSyncSecret,
		FlushInterval:   telemetry.DefaultFlushInterval,
		MaxBuffer:       telemetry.DefaultMaxBuffer,
	})

	srv := server.New(server.Options{
		Verifier:  verifier,
		Cache:     cache,
		Sync:      syn,
		Resolver:  ssrf.NewUpstreamResolver(cfg.UpstreamDNS),
		Audit:     logger,
		Telemetry: tel,
	})

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.ListenAddr, err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Run initial control-plane sync immediately so state is warm at startup;
	// if unreachable, fail-closed staleness stays active until sync succeeds.
	initCtx, initCancel := context.WithTimeout(ctx, 10*time.Second)
	_ = syn.SyncOnce(initCtx)
	initCancel()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		syn.Run(ctx)
	}()

	if tel != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tel.Run(ctx)
		}()
	}

	if hc.Enabled() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			hc.Run(ctx)
		}()
	}

	httpServer := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	logger.Log(audit.Event{
		Event:   "agent_started",
		Verdict: "allow",
		Detail:  "listening",
	})

	errCh := make(chan error, 1)
	go func() {
		if err := httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	var serveErr error
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
		serveErr = <-errCh
	case serveErr = <-errCh:
		stop()
	}

	wg.Wait()
	return serveErr
}
