// Package app wires the pieces of site-scout together: the database, the
// single outbound HTTP client, the diagnosis engine, the collector registry
// and the web UI. The CLI and the tests both build the app through Open so
// that production and test configurations never drift apart.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/tonbiattack/site-scout/internal/collect"
	"github.com/tonbiattack/site-scout/internal/diagnose"
	"github.com/tonbiattack/site-scout/internal/lighthouse"
	"github.com/tonbiattack/site-scout/internal/safehttp"
	"github.com/tonbiattack/site-scout/internal/store"
	"github.com/tonbiattack/site-scout/internal/web"
)

// Options configures an App. The zero value is usable through Open.
type Options struct {
	// DBPath is the SQLite file. ":memory:" keeps everything in RAM.
	DBPath string
	// AllowPrivate disables the SSRF guard. Only for local test targets.
	AllowPrivate bool
	// Lighthouse is the binary name or path; an empty value means "lighthouse".
	Lighthouse string
	// LighthouseMode is off, auto or on.
	LighthouseMode string
	// MaxLinks caps the outbound links probed per site.
	MaxLinks int
	// Workers is the number of sites diagnosed in parallel.
	Workers int
	// UserAgent overrides the default.
	UserAgent string
	// Timeout bounds a single HTTP request.
	Timeout time.Duration
	// Version is reported by the CLI, the footer and the JSON export.
	Version string
	// Logger receives structured logs; nil means discard.
	Logger *slog.Logger
}

// App holds the wired dependencies.
type App struct {
	Store  *store.Store
	Client *safehttp.Client
	Engine *diagnose.Engine
	Lighthouse *lighthouse.Runner
	Registry   *collect.Registry
	Jobs       *web.Manager
	Web        *web.Server

	opts Options
}

// Open opens the database and builds every dependency.
func Open(ctx context.Context, opts Options) (*App, error) {
	if opts.DBPath == "" {
		opts.DBPath = "site-scout.db"
	}
	if opts.Workers < 1 {
		opts.Workers = 4
	}
	if opts.MaxLinks <= 0 {
		opts.MaxLinks = 12
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	switch opts.LighthouseMode {
	case "", "auto":
		opts.LighthouseMode = "auto"
	case "off", "on":
	default:
		return nil, fmt.Errorf("lighthouse モードが不正です: %q (off/auto/on)", opts.LighthouseMode)
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	}

	if opts.DBPath != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(opts.DBPath), 0o755); err != nil && filepath.Dir(opts.DBPath) != "." {
			return nil, fmt.Errorf("データベースのディレクトリを作成できません: %w", err)
		}
	}

	st, err := store.Open(opts.DBPath)
	if err != nil {
		return nil, err
	}

	httpOpts := safehttp.DefaultOptions()
	httpOpts.AllowPrivate = opts.AllowPrivate
	httpOpts.Timeout = opts.Timeout
	if opts.UserAgent != "" {
		httpOpts.UserAgent = opts.UserAgent
	}
	client := safehttp.New(httpOpts)

	lh := lighthouse.New(opts.Lighthouse, 90*time.Second)
	engine := diagnose.New(client, diagnose.Options{
		MaxLinks:        opts.MaxLinks,
		LinkConcurrency: 3,
		LinkTimeout:     8 * time.Second,
		LighthouseMode:  diagnose.LighthouseMode(opts.LighthouseMode),
	}, lh)

	registry := collect.NewRegistry(client, httpOpts.UserAgent)
	jobs := web.NewManager(st, engine, opts.Workers)

	srv, err := web.New(web.Config{
		Store:        st,
		Engine:       engine,
		Registry:     registry,
		Jobs:         jobs,
		Version:      opts.Version,
		AllowPrivate: opts.AllowPrivate,
		Logger:       opts.Logger,
	})
	if err != nil {
		_ = st.Close()
		return nil, err
	}

	return &App{
		Store:      st,
		Client:     client,
		Engine:     engine,
		Lighthouse: lh,
		Registry:   registry,
		Jobs:       jobs,
		Web:        srv,
		opts:       opts,
	}, nil
}

// UserAgent is the value sent with every request.
func (a *App) UserAgent() string { return a.Client.Options().UserAgent }

// Workers is the configured diagnosis parallelism.
func (a *App) Workers() int { return a.opts.Workers }

// LighthouseAvailable reports whether a Lighthouse binary was found.
func (a *App) LighthouseAvailable() bool {
	_, ok := a.Lighthouse.Command()
	return ok
}

// Shutdown cancels running jobs, waits briefly and closes the database.
func (a *App) Shutdown(ctx context.Context) error {
	a.Jobs.CancelAll()
	done := make(chan struct{})
	go func() {
		a.Jobs.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	var errs []error
	if err := a.Store.Close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
