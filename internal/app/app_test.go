package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOpenAndShutdown(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "nested", "test.db")

	a, err := Open(context.Background(), Options{
		DBPath:          dbPath,
		AllowPrivate:    true,
		LighthouseMode:  "off",
		MaxLinks:        3,
		Workers:         2,
		Lighthouse:      "definitely-not-installed-lighthouse",
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if a.Store == nil || a.Engine == nil || a.Registry == nil || a.Jobs == nil || a.Web == nil {
		t.Fatal("Open must wire every component")
	}
	if a.Workers() != 2 {
		t.Errorf("workers = %d", a.Workers())
	}
	if a.LighthouseAvailable() {
		t.Error("a nonexistent lighthouse must not be reported as available")
	}
	if !strings.Contains(a.UserAgent(), "site-scout") {
		t.Errorf("user agent = %q", a.UserAgent())
	}
	if a.Web.Handler() == nil {
		t.Fatal("the web handler must be usable")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := a.Store.DB().Ping(); err == nil {
		t.Fatal("the database must be closed after Shutdown")
	}
}

func TestOpenRejectsUnknownLighthouseMode(t *testing.T) {
	_, err := Open(context.Background(), Options{
		DBPath:         filepath.Join(t.TempDir(), "x.db"),
		LighthouseMode: "sometimes",
	})
	if err == nil {
		t.Fatal("an unknown mode must be rejected")
	}
}

func TestOpenUsesDefaults(t *testing.T) {
	a, err := Open(context.Background(), Options{DBPath: filepath.Join(t.TempDir(), "x.db"), LighthouseMode: "off"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		a.Shutdown(ctx)
	}()
	if a.Workers() != 4 {
		t.Errorf("default workers = %d", a.Workers())
	}
	if a.Engine.Options.MaxLinks != 12 {
		t.Errorf("default max links = %d", a.Engine.Options.MaxLinks)
	}
}
