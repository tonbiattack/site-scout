package lighthouse

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCommandMissing(t *testing.T) {
	r := New("definitely-not-installed-lighthouse", time.Second)
	if r.Available() {
		t.Fatal("a missing binary must not be available")
	}
	if _, ok := r.Command(); ok {
		t.Fatal("Command must report missing")
	}
	if _, err := r.Run(context.Background(), "https://example.com/"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Run err = %v, want ErrUnavailable", err)
	}
}

func TestCommandFindsExistingBinary(t *testing.T) {
	r := New("go", time.Second)
	path, ok := r.Command()
	if !ok {
		t.Skip("the go binary is not on PATH")
	}
	if path == "" {
		t.Fatal("path must be resolved")
	}
}
