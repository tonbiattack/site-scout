// Package safehttp is the single outbound HTTP client used by the collector
// and the diagnosis engine. It centralizes the behaviours the issue requires:
// SSRF protection, a per-host rate limit, timeouts, bounded response bodies,
// retry with backoff for 429/503, and a short-lived response cache.
package safehttp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultUserAgent identifies the tool to servers. Operators can override it
// with the -user-agent flag.
const DefaultUserAgent = "site-scout/0.1 (+https://github.com/tonbiattack/site-scout)"

// Options configures a Client. The zero value is not usable; use DefaultOptions.
type Options struct {
	UserAgent    string
	Timeout      time.Duration // per request, including redirects
	MaxBodyBytes int64         // response body cap
	AllowPrivate bool          // allow loopback/private addresses (local testing only)
	PerHostDelay time.Duration // minimum gap between requests to one host
	MaxRetries   int           // retries for 429/502/503/504 and transient errors
	CacheTTL     time.Duration // 0 disables the cache
	MaxRedirects int
}

// DefaultOptions returns conservative defaults: 10s timeout, 2 MiB body cap,
// one request per second per host, two retries and a 10 minute cache.
func DefaultOptions() Options {
	return Options{
		UserAgent:    DefaultUserAgent,
		Timeout:      10 * time.Second,
		MaxBodyBytes: 2 << 20,
		PerHostDelay: time.Second,
		MaxRetries:   2,
		CacheTTL:     10 * time.Minute,
		MaxRedirects: 5,
	}
}

// ErrorKind classifies an outbound failure.
type ErrorKind string

const (
	KindBlocked  ErrorKind = "blocked"  // SSRF guard rejected the target
	KindDNS      ErrorKind = "dns"      // name resolution failed
	KindTimeout  ErrorKind = "timeout"  // deadline exceeded
	KindTLS      ErrorKind = "tls"      // certificate or handshake failure
	KindNetwork  ErrorKind = "network"  // connection refused/reset
	KindInvalid  ErrorKind = "invalid"  // malformed URL or scheme
	KindCanceled ErrorKind = "canceled" // caller canceled
)

// Error wraps an outbound failure with a kind so the diagnosis engine can
// distinguish "the site is down" from "we were not allowed to try".
type Error struct {
	Kind ErrorKind
	URL  string
	Err  error
}

func (e *Error) Error() string {
	return fmt.Sprintf("%s: %s: %v", e.Kind, e.URL, e.Err)
}

func (e *Error) Unwrap() error { return e.Err }

// Unreachable reports whether the failure means no HTTP response was obtained.
func Unreachable(err error) bool {
	var e *Error
	if !errors.As(err, &e) {
		return false
	}
	switch e.Kind {
	case KindDNS, KindTimeout, KindTLS, KindNetwork:
		return true
	}
	return false
}

// Blocked reports whether the SSRF guard rejected the target.
func Blocked(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Kind == KindBlocked
}

// Response is a fully-read HTTP response.
type Response struct {
	Status    int
	Header    http.Header
	Body      []byte
	FinalURL  string
	Redirects []string
	Elapsed   time.Duration
	TLS       *tls.ConnectionState
	FromCache bool
	Truncated bool
}

// Client is safe to use concurrently.
type Client struct {
	opts     Options
	http     *http.Client
	resolver *net.Resolver

	mu      sync.Mutex
	lastHit map[string]time.Time
	cache   map[string]cacheEntry

	now func() time.Time
}

type cacheEntry struct {
	resp     *Response
	expires  time.Time
	etag     string
	lastMod  string
}

// New builds a Client.
func New(opts Options) *Client {
	if opts.UserAgent == "" {
		opts.UserAgent = DefaultUserAgent
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = 2 << 20
	}
	if opts.MaxRedirects <= 0 {
		opts.MaxRedirects = 5
	}
	c := &Client{
		opts:     opts,
		resolver: net.DefaultResolver,
		lastHit:  make(map[string]time.Time),
		cache:    make(map[string]cacheEntry),
		now:      time.Now,
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           c.dialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	c.http = &http.Client{
		Transport: tr,
		Timeout:   opts.Timeout,
		// Redirects are followed manually so every hop is validated.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return c
}

// Options exposes the effective options (used by the UI to show limits).
func (c *Client) Options() Options { return c.opts }

// Invalidate drops cached responses for a URL so that a re-diagnosis fetches
// the page again.
func (c *Client) Invalidate(rawURL string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.cache, "GET "+rawURL)
	delete(c.cache, "HEAD "+rawURL)
}

// Validate checks that rawURL is an http(s) URL whose host resolves only to
// addresses the SSRF policy allows.
func (c *Client) Validate(ctx context.Context, rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return &Error{Kind: KindInvalid, URL: rawURL, Err: err}
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return &Error{Kind: KindInvalid, URL: rawURL, Err: fmt.Errorf("scheme %q is not allowed", u.Scheme)}
	}
	host := u.Hostname()
	if host == "" {
		return &Error{Kind: KindInvalid, URL: rawURL, Err: errors.New("missing host")}
	}
	if strings.EqualFold(host, "localhost") && !c.opts.AllowPrivate {
		return &Error{Kind: KindBlocked, URL: rawURL, Err: errors.New("localhost is blocked; use -allow-private for local testing")}
	}
	if ip := net.ParseIP(host); ip != nil {
		if err := c.checkIP(ip); err != nil {
			return &Error{Kind: KindBlocked, URL: rawURL, Err: err}
		}
		return nil
	}
	ips, err := c.resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return &Error{Kind: KindDNS, URL: rawURL, Err: err}
	}
	if len(ips) == 0 {
		return &Error{Kind: KindDNS, URL: rawURL, Err: errors.New("no addresses found")}
	}
	for _, ipa := range ips {
		if err := c.checkIP(ipa.IP); err != nil {
			return &Error{Kind: KindBlocked, URL: rawURL, Err: err}
		}
	}
	return nil
}

func (c *Client) checkIP(ip net.IP) error {
	if c.opts.AllowPrivate {
		return nil
	}
	if ip == nil {
		return errors.New("unparseable address")
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return fmt.Errorf("address %s is not a public address", ip)
	}
	if v4 := ip.To4(); v4 != nil && v4[0] == 0 {
		return fmt.Errorf("address %s is not a public address", ip)
	}
	if ip.Equal(net.IPv4bcast) {
		return errors.New("broadcast address is not allowed")
	}
	return nil
}

func (c *Client) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if ip := net.ParseIP(host); ip != nil {
		if err := c.checkIP(ip); err != nil {
			return nil, err
		}
		return d.DialContext(ctx, network, addr)
	}
	ips, err := c.resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses for %s", host)
	}
	for _, ipa := range ips {
		if err := c.checkIP(ipa.IP); err != nil {
			return nil, err
		}
	}
	var lastErr error
	for _, ipa := range ips {
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ipa.IP.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// Get performs a GET request.
func (c *Client) Get(ctx context.Context, rawURL string) (*Response, error) {
	return c.Do(ctx, http.MethodGet, rawURL)
}

// Head performs a HEAD request.
func (c *Client) Head(ctx context.Context, rawURL string) (*Response, error) {
	return c.Do(ctx, http.MethodHead, rawURL)
}

// Do performs one request, following redirects manually and retrying
// transient failures.
func (c *Client) Do(ctx context.Context, method, rawURL string) (*Response, error) {
	if method == http.MethodGet && c.opts.CacheTTL > 0 {
		if resp := c.fromCache(rawURL); resp != nil {
			return resp, nil
		}
	}
	var lastErr error
	attempts := c.opts.MaxRetries + 1
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			delay := backoff(attempt)
			select {
			case <-ctx.Done():
				return nil, &Error{Kind: KindCanceled, URL: rawURL, Err: ctx.Err()}
			case <-time.After(delay):
			}
		}
		resp, err := c.doOnce(ctx, method, rawURL)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				return nil, &Error{Kind: KindCanceled, URL: rawURL, Err: ctx.Err()}
			}
			if retryableErr(err) && attempt < attempts-1 {
				continue
			}
			return nil, err
		}
		if retryableStatus(resp.Status) && attempt < attempts-1 {
			if wait := retryAfter(resp.Header); wait > 0 {
				select {
				case <-ctx.Done():
					return nil, &Error{Kind: KindCanceled, URL: rawURL, Err: ctx.Err()}
				case <-time.After(wait):
				}
			}
			lastErr = fmt.Errorf("HTTP %d", resp.Status)
			continue
		}
		if method == http.MethodGet && c.opts.CacheTTL > 0 && resp.Status < 500 {
			c.putCache(rawURL, resp)
		}
		return resp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("request failed")
	}
	return nil, lastErr
}

func (c *Client) doOnce(ctx context.Context, method, rawURL string) (*Response, error) {
	start := c.now()
	cur := rawURL
	var redirects []string
	for hop := 0; hop <= c.opts.MaxRedirects; hop++ {
		if err := c.Validate(ctx, cur); err != nil {
			return nil, err
		}
		if err := c.waitTurn(ctx, cur); err != nil {
			return nil, &Error{Kind: KindCanceled, URL: cur, Err: err}
		}
		req, err := http.NewRequestWithContext(ctx, method, cur, nil)
		if err != nil {
			return nil, &Error{Kind: KindInvalid, URL: cur, Err: err}
		}
		req.Header.Set("User-Agent", c.opts.UserAgent)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		req.Header.Set("Accept-Language", "ja,en;q=0.8")
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, classify(cur, err)
		}
		if isRedirect(resp.StatusCode) {
			loc := resp.Header.Get("Location")
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if loc == "" {
				return nil, &Error{Kind: KindInvalid, URL: cur, Err: errors.New("redirect without Location")}
			}
			next, err := resp.Request.URL.Parse(loc)
			if err != nil {
				return nil, &Error{Kind: KindInvalid, URL: cur, Err: err}
			}
			redirects = append(redirects, cur)
			cur = next.String()
			if hop == c.opts.MaxRedirects {
				return nil, &Error{Kind: KindInvalid, URL: rawURL, Err: fmt.Errorf("too many redirects (>%d)", c.opts.MaxRedirects)}
			}
			continue
		}
		body, truncated, err := readLimited(resp.Body, c.opts.MaxBodyBytes)
		_ = resp.Body.Close()
		if err != nil {
			return nil, classify(cur, err)
		}
		return &Response{
			Status:    resp.StatusCode,
			Header:    resp.Header,
			Body:      body,
			FinalURL:  cur,
			Redirects: redirects,
			Elapsed:   c.now().Sub(start),
			TLS:       resp.TLS,
			Truncated: truncated,
		}, nil
	}
	return nil, &Error{Kind: KindInvalid, URL: rawURL, Err: errors.New("redirect loop")}
}

func (c *Client) waitTurn(ctx context.Context, rawURL string) error {
	if c.opts.PerHostDelay <= 0 {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	host := u.Hostname()
	for {
		c.mu.Lock()
		last, ok := c.lastHit[host]
		wait := time.Duration(0)
		if ok {
			if wait = c.opts.PerHostDelay - c.now().Sub(last); wait < 0 {
				wait = 0
			}
		}
		c.lastHit[host] = c.now().Add(wait)
		c.mu.Unlock()
		if wait <= 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

func (c *Client) fromCache(rawURL string) *Response {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.cache["GET "+rawURL]
	if !ok {
		return nil
	}
	if c.now().After(e.expires) {
		delete(c.cache, "GET "+rawURL)
		return nil
	}
	cp := *e.resp
	cp.Header = e.resp.Header.Clone()
	cp.Body = append([]byte(nil), e.resp.Body...)
	cp.FromCache = true
	cp.Redirects = append([]string(nil), e.resp.Redirects...)
	return &cp
}

func (c *Client) putCache(rawURL string, resp *Response) {
	if strings.Contains(strings.ToLower(resp.Header.Get("Cache-Control")), "no-store") {
		return
	}
	cp := *resp
	cp.Header = resp.Header.Clone()
	cp.Body = append([]byte(nil), resp.Body...)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cache["GET "+rawURL] = cacheEntry{
		resp:    &cp,
		expires: c.now().Add(c.opts.CacheTTL),
		etag:    resp.Header.Get("ETag"),
		lastMod: resp.Header.Get("Last-Modified"),
	}
}

// CacheLen reports the number of cached responses (tests and diagnostics).
func (c *Client) CacheLen() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.cache)
}

func readLimited(r io.Reader, max int64) ([]byte, bool, error) {
	var buf strings.Builder
	n, err := io.Copy(&buf, io.LimitReader(r, max+1))
	if err != nil {
		return nil, false, err
	}
	if n > max {
		b := []byte(buf.String())
		return b[:max], true, nil
	}
	return []byte(buf.String()), false, nil
}

func isRedirect(code int) bool {
	switch code {
	case 301, 302, 303, 307, 308:
		return true
	}
	return false
}

func retryableStatus(code int) bool {
	switch code {
	case 429, 502, 503, 504:
		return true
	}
	return false
}

func retryableErr(err error) bool {
	var e *Error
	if !errors.As(err, &e) {
		return false
	}
	return e.Kind == KindTimeout || e.Kind == KindNetwork
}

func backoff(attempt int) time.Duration {
	d := time.Duration(1<<uint(attempt-1)) * 500 * time.Millisecond
	if d > 5*time.Second {
		d = 5 * time.Second
	}
	return d
}

func retryAfter(h http.Header) time.Duration {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
		d := time.Duration(secs) * time.Second
		if d > 10*time.Second {
			d = 10 * time.Second
		}
		return d
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			if d > 10*time.Second {
				d = 10 * time.Second
			}
			return d
		}
	}
	return 0
}

func classify(rawURL string, err error) error {
	if errors.Is(err, context.Canceled) {
		return &Error{Kind: KindCanceled, URL: rawURL, Err: err}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &Error{Kind: KindTimeout, URL: rawURL, Err: err}
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return &Error{Kind: KindDNS, URL: rawURL, Err: err}
	}
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return &Error{Kind: KindTLS, URL: rawURL, Err: err}
	}
	var recErr tls.RecordHeaderError
	if errors.As(err, &recErr) {
		return &Error{Kind: KindTLS, URL: rawURL, Err: err}
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return &Error{Kind: KindTimeout, URL: rawURL, Err: err}
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "tls:"), strings.Contains(msg, "x509:"):
		return &Error{Kind: KindTLS, URL: rawURL, Err: err}
	case strings.Contains(msg, "no such host"):
		return &Error{Kind: KindDNS, URL: rawURL, Err: err}
	case strings.Contains(msg, "connection refused"), strings.Contains(msg, "connection reset"),
		strings.Contains(msg, "EOF"), strings.Contains(msg, "broken pipe"):
		return &Error{Kind: KindNetwork, URL: rawURL, Err: err}
	}
	return &Error{Kind: KindNetwork, URL: rawURL, Err: err}
}
