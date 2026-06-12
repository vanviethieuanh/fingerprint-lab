package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"fingerprint-lab/internal/server"
	"fingerprint-lab/internal/storage"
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
	if err := flags.Parse(args); err != nil {
		return err
	}

	store, err := storage.Open(context.Background(), *dbPath)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer store.Close()

	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           server.New(store),
		ReadHeaderTimeout: 5 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errc := make(chan error, 1)
	go func() {
		slog.Info("fingerprint lab server started", "addr", *addr, "url", "http://"+*addr, "db", *dbPath)
		err := httpServer.ListenAndServe()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
			return
		}
		errc <- nil
	}()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return httpServer.Shutdown(shutdownCtx)
	}
}

func usageError() error {
	return errors.New(usage())
}

func usage() string {
	return `Usage:
  fp-lab serve [--addr localhost:8080] [--db ./fingerprint-lab.db]

Commands:
  serve    Start the local Fingerprint Lab server`
}
