package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"fingerprint-lab/internal/collector"
	"fingerprint-lab/internal/server"
	"fingerprint-lab/internal/storage"
	"fingerprint-lab/internal/tlscert"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return usageError()
	}

	switch args[0] {
	case "serve":
		return runServe(args[1:])
	case "help", "-h", "--help":
		return usageError()
	default:
		return fmt.Errorf("unknown command %q\n\n%s", args[0], usage())
	}
}

func runServe(args []string) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)

	addr := flags.String("addr", "localhost:8080", "address to bind")
	dbPath := flags.String("db", "./fingerprint-lab.db", "SQLite database path")
	https := flags.Bool("https", false, "enable HTTPS listener with a persistent local self-signed certificate")
	httpsAddr := flags.String("https-addr", "localhost:8443", "HTTPS address to bind")
	certPath := flags.String("cert", "./fingerprint-lab-certs/localhost.crt", "HTTPS certificate path")
	keyPath := flags.String("key", "./fingerprint-lab-certs/localhost.key", "HTTPS private key path")
	if err := flags.Parse(args); err != nil {
		return err
	}

	store, err := storage.Open(context.Background(), *dbPath)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer store.Close()

	handler := server.New(store)
	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	servers := []*http.Server{httpServer}
	if *https {
		if err := tlscert.EnsureSelfSigned(*certPath, *keyPath); err != nil {
			return fmt.Errorf("ensure HTTPS certificate: %w", err)
		}

		// Create TLS config with GetCertificate callback to capture ClientHello
		tlsConfig := &tls.Config{
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				// Capture ClientHello data for later use in request handling
				collector.CaptureClientHello(hello)
				// Load and return the certificate for this request
				cert, err := tls.LoadX509KeyPair(*certPath, *keyPath)
				if err != nil {
					slog.Error("load certificate", "error", err)
					return nil, err
				}
				return &cert, nil
			},
		}

		httpsServer := &http.Server{
			Addr:              *httpsAddr,
			Handler:           handler,
			ReadHeaderTimeout: 5 * time.Second,
			TLSConfig:         tlsConfig,
		}
		servers = append(servers, httpsServer)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Start background goroutine to cleanup expired ClientHello captures
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			collector.CleanupExpiredCaptures(collector.DefaultTTL)
		}
	}()

	errc := make(chan error, len(servers))
	go func() {
		slog.Info("fingerprint lab server started", "addr", *addr, "url", "http://"+*addr, "db", *dbPath)
		err := httpServer.ListenAndServe()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
			return
		}
		errc <- nil
	}()
	if *https {
		httpsServer := servers[1]
		go func() {
			slog.Info("fingerprint lab HTTPS server started", "addr", *httpsAddr, "url", "https://"+*httpsAddr, "cert", *certPath)
			err := httpsServer.ListenAndServeTLS(*certPath, *keyPath)
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- err
				return
			}
			errc <- nil
		}()
	}

	select {
	case err := <-errc:
		shutdownServers(servers)
		return err
	case <-ctx.Done():
		return shutdownServers(servers)
	}
}

func shutdownServers(servers []*http.Server) error {
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var shutdownErr error
	for _, server := range servers {
		if err := server.Shutdown(shutdownCtx); err != nil && shutdownErr == nil {
			shutdownErr = err
		}
	}
	return shutdownErr
}

func usageError() error {
	return errors.New(usage())
}

func usage() string {
	return `Usage:
  fp-lab serve [--addr localhost:8080] [--db ./fingerprint-lab.db] [--https]

Commands:
  serve    Start the local Fingerprint Lab server`
}
