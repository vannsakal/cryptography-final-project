// Command votara-web serves VOTARA's browser interface.
//
// The CLI remains the primary entry point (go run .). This command wraps the
// same voting.Service in a small local HTTP server:
//
//	go run ./cmd/web
//	go run ./cmd/web -addr 127.0.0.1:9090 -data /tmp/votara-web-data
//
// It is an educational prototype: no TLS, demo-grade authentication, and a
// single local process. Do not expose it to a network.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"votara/internal/store"
	"votara/internal/voting"
	"votara/internal/web"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "HTTP listen address")
	dir := flag.String("data", "data", "VOTARA data directory")
	flag.Parse()

	if err := run(*addr, *dir); err != nil {
		fmt.Fprintln(os.Stderr, "votara-web:", err)
		os.Exit(1)
	}
}

func run(addr, dir string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	switch host {
	case "127.0.0.1", "localhost", "::1":
	default:
		log.Printf("WARNING: listening on %q; this demo has no TLS and only "+
			"demo-grade authentication. Do not expose it.", addr)
	}

	st, err := store.New(dir)
	if err != nil {
		return err
	}
	// The web server owns the data directory for its lifetime; the CLI cannot
	// use the same directory while it runs.
	lock, err := st.AcquireLock()
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()

	webServer, err := web.New(voting.New(st))
	if err != nil {
		return err
	}

	httpServer := &http.Server{
		Addr:              addr,
		Handler:           webServer.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("VOTARA web UI: http://%s (data: %s)", addr, st.Dir())
		errCh <- httpServer.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			return err
		}
		if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	return nil
}
