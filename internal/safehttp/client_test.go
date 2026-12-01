package safehttp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testClient(t *testing.T) *Client {
	t.Helper()
	o := DefaultOptions()
	o.AllowPrivate = true
	o.PerHostDelay = 0
	o.CacheTTL = 0
	o.Timeout = 5 * time.Second
	o.MaxRetries = 1
	return New(o)
}

func TestGetOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("User-Agent"); !strings.HasPrefix(got, "site-scout/") {
			t.Errorf("unexpected User-Agent %q", got)
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><title>ok</title></html>")
	}))
	defer srv.Close()

	resp, err := testClient(t).Get(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if resp.Status != 200 {
		t.Fatalf("status = %d", resp.Status)
	}
	if !strings.Contains(string(resp.Body), "<title>ok</title>") {
		t.Fatalf("body = %q", resp.Body)
	}
	if resp.FinalURL != srv.URL {
		t.Fatalf("final URL = %q", resp.FinalURL)
	}
}

func TestBlocksPrivateByDefault(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler must not be reached")
	}))
	defer srv.Close()

	o := DefaultOptions()
	o.PerHostDelay = 0
	o.CacheTTL = 0
	c := New(o)
	_, err := c.Get(context.Background(), srv.URL)
	if err == nil {
		t.Fatal("expected the SSRF guard to reject a loopback target")
	}
	var e *Error
	if !errors.As(err, &e) || e.Kind != KindBlocked {
		t.Fatalf("kind = %v, want blocked (%v)", e, err)
	}
	if Unreachable(err) {
		t.Error("a blocked request must not be reported as unreachable")
	}
	if !Blocked(err) {
		t.Error("Blocked() should be true")
	}
}

func TestRejectsNonHTTPScheme(t *testing.T) {
	c := testClient(t)
	for _, u := range []string{"file:///etc/passwd", "ftp://example.com/x", "gopher://x/"} {
		if _, err := c.Get(context.Background(), u); err == nil {
			t.Errorf("%s should be rejected", u)
		}
	}
}

func TestFollowsRedirectsAndRecordsChain(t *testing.T) {
	var final *httptest.Server
	final = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/middle", http.StatusMovedPermanently)
			return
		}
		if r.URL.Path == "/middle" {
			http.Redirect(w, r, final.URL+"/end", http.StatusFound)
			return
		}
		fmt.Fprint(w, "arrived")
	}))
	defer final.Close()

	resp, err := testClient(t).Get(context.Background(), final.URL+"/start")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if resp.Status != 200 || string(resp.Body) != "arrived" {
		t.Fatalf("status=%d body=%q", resp.Status, resp.Body)
	}
	if len(resp.Redirects) != 2 {
		t.Fatalf("redirects = %v", resp.Redirects)
	}
	if !strings.HasSuffix(resp.FinalURL, "/end") {
		t.Fatalf("final = %q", resp.FinalURL)
	}
}

func TestValidateRejectsInternalTargets(t *testing.T) {
	c := New(DefaultOptions()) // AllowPrivate is false here.
	ctx := context.Background()
	for _, u := range []string{
		"http://127.0.0.1/",
		"http://localhost/",
		"http://127.0.0.1:8080/admin",
		"http://10.1.2.3/",
		"http://172.16.0.1/",
		"http://192.168.1.1/",
		"http://169.254.169.254/latest/meta-data/",
		"http://[::1]/",
		"http://0.0.0.0/",
	} {
		err := c.Validate(ctx, u)
		if err == nil {
			t.Errorf("Validate(%q) should be rejected", u)
			continue
		}
		var e *Error
		if !errors.As(err, &e) || e.Kind != KindBlocked {
			t.Errorf("Validate(%q) kind = %v (%v)", u, e, err)
		}
	}
}

func TestValidateAllowsPrivateWhenOptedIn(t *testing.T) {
	o := DefaultOptions()
	o.AllowPrivate = true
	c := New(o)
	if err := c.Validate(context.Background(), "http://127.0.0.1:8111/"); err != nil {
		t.Fatalf("AllowPrivate should permit loopback: %v", err)
	}
}

func TestRetriesOn503(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) == 1 {
			w.Header().Set("Retry-After", "0")
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprint(w, "fine")
	}))
	defer srv.Close()

	resp, err := testClient(t).Get(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if resp.Status != 200 || string(resp.Body) != "fine" {
		t.Fatalf("status=%d body=%q", resp.Status, resp.Body)
	}
	if n := atomic.LoadInt32(&calls); n != 2 {
		t.Fatalf("calls = %d, want 2", n)
	}
}

func TestNoRetryOn404(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		http.Error(w, "nope", http.StatusNotFound)
	}))
	defer srv.Close()

	resp, err := testClient(t).Get(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if resp.Status != 404 {
		t.Fatalf("status = %d", resp.Status)
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("calls = %d, want 1", n)
	}
}

func TestBodyIsTruncated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, strings.Repeat("a", 128))
	}))
	defer srv.Close()

	o := DefaultOptions()
	o.AllowPrivate = true
	o.PerHostDelay = 0
	o.CacheTTL = 0
	o.MaxBodyBytes = 16
	c := New(o)

	resp, err := c.Get(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(resp.Body) != 16 {
		t.Fatalf("len(body) = %d", len(resp.Body))
	}
	if !resp.Truncated {
		t.Error("Truncated should be set")
	}
}

func TestCacheServesSecondGet(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		fmt.Fprintf(w, "hit %d", atomic.LoadInt32(&calls))
	}))
	defer srv.Close()

	o := DefaultOptions()
	o.AllowPrivate = true
	o.PerHostDelay = 0
	o.CacheTTL = time.Minute
	c := New(o)

	first, err := c.Get(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("first: %v", err)
	}
	second, err := c.Get(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("second: %v", err)
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("calls = %d, want 1 (cache)", n)
	}
	if !second.FromCache || string(first.Body) != string(second.Body) {
		t.Fatalf("second.FromCache=%v body=%q", second.FromCache, second.Body)
	}
	if c.CacheLen() != 1 {
		t.Fatalf("cache len = %d", c.CacheLen())
	}
	c.Invalidate(srv.URL)
	if c.CacheLen() != 0 {
		t.Fatalf("cache len after invalidate = %d", c.CacheLen())
	}
}

func TestTimeoutIsClassified(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
	}))
	defer srv.Close()

	o := DefaultOptions()
	o.AllowPrivate = true
	o.PerHostDelay = 0
	o.CacheTTL = 0
	o.Timeout = 50 * time.Millisecond
	o.MaxRetries = 0
	c := New(o)

	_, err := c.Get(context.Background(), srv.URL)
	if err == nil {
		t.Fatal("expected a timeout")
	}
	var e *Error
	if !errors.As(err, &e) || e.Kind != KindTimeout {
		t.Fatalf("kind = %v (%v)", e, err)
	}
	if !Unreachable(err) {
		t.Error("a timeout means the site could not be reached")
	}
}

func TestContextCancelIsCanceled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	_, err := testClient(t).Get(ctx, srv.URL)
	if err == nil {
		t.Fatal("expected cancellation")
	}
	var e *Error
	if !errors.As(err, &e) || e.Kind != KindCanceled {
		t.Fatalf("kind = %v (%v)", e, err)
	}
}
