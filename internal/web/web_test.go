package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tonbiattack/site-scout/internal/collect"
	"github.com/tonbiattack/site-scout/internal/diagnose"
	"github.com/tonbiattack/site-scout/internal/model"
	"github.com/tonbiattack/site-scout/internal/normalize"
	"github.com/tonbiattack/site-scout/internal/safehttp"
	"github.com/tonbiattack/site-scout/internal/store"
)

type testEnv struct {
	web     *httptest.Server
	fixture *httptest.Server
	store   *store.Store
	jobs    *Manager
	engine  *diagnose.Engine
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()

	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(`<!doctype html><html lang="ja"><head>
<meta charset="utf-8"><title>テスト用ページ | 架空の会社</title>
<meta name="description" content="テスト用のフィクスチャページです。診断ツールの動作確認にだけ使います。">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="canonical" href="/">
</head><body><h1>テスト用ページ</h1><h2>見出し</h2>
<p>本文です。診断の表示を確認するための十分な長さの文章をここに置きます。</p>
<a href="/missing.html">存在しないページ</a>
<img src="/logo.png" alt="ロゴ">
</body></html>`))
	}))
	t.Cleanup(fixture.Close)

	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	o := safehttp.DefaultOptions()
	o.AllowPrivate = true
	o.PerHostDelay = 0
	o.CacheTTL = 0
	o.MaxRetries = 0
	o.Timeout = 5 * time.Second
	client := safehttp.New(o)

	engine := diagnose.New(client, diagnose.Options{
		MaxLinks: 3, LinkConcurrency: 2, LinkTimeout: 2 * time.Second, LighthouseMode: diagnose.LighthouseOff,
	}, nil)
	jobs := NewManager(st, engine, 1)
	reg := collect.NewRegistry(client, "site-scout-test")

	srv, err := New(Config{
		Store: st, Engine: engine, Registry: reg, Jobs: jobs,
		Version: "test", AllowPrivate: true,
	})
	if err != nil {
		t.Fatalf("web.New: %v", err)
	}
	webSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(webSrv.Close)
	return &testEnv{web: webSrv, fixture: fixture, store: st, jobs: jobs, engine: engine}
}

func (e *testEnv) client() *http.Client {
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       15 * time.Second,
	}
}

func (e *testEnv) get(t *testing.T, path string) (int, string, http.Header) {
	t.Helper()
	resp, err := e.client().Get(e.web.URL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return resp.StatusCode, string(body), resp.Header
}

func (e *testEnv) post(t *testing.T, path string, form url.Values) (int, string) {
	t.Helper()
	resp, err := e.client().PostForm(e.web.URL+path, form)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Location") + "\n" + string(body)
}

func TestPagesRender(t *testing.T) {
	env := newTestEnv(t)
	pages := []string{"/", "/sites", "/collect", "/collect?p=csv", "/import", "/jobs"}
	for _, p := range pages {
		status, body, _ := env.get(t, p)
		if status != http.StatusOK {
			t.Errorf("GET %s = %d", p, status)
			continue
		}
		if !strings.Contains(body, "site-scout") {
			t.Errorf("GET %s does not render the layout", p)
		}
	}
}

func TestHealthz(t *testing.T) {
	env := newTestEnv(t)
	status, body, _ := env.get(t, "/healthz")
	if status != http.StatusOK || !strings.Contains(body, `"ok"`) {
		t.Fatalf("healthz = %d %s", status, body)
	}
}

func TestSecurityHeaders(t *testing.T) {
	env := newTestEnv(t)
	_, _, h := env.get(t, "/")
	if h.Get("X-Content-Type-Options") != "nosniff" || h.Get("X-Frame-Options") != "DENY" || h.Get("Referrer-Policy") == "" {
		t.Fatalf("headers = %v", h)
	}
}

func TestStaticAndFavicon(t *testing.T) {
	env := newTestEnv(t)
	status, body, ct := env.get(t, "/static/style.css")
	if status != http.StatusOK || len(body) == 0 || !strings.Contains(ct.Get("Content-Type"), "css") {
		t.Fatalf("style.css = %d %q %q", status, ct.Get("Content-Type"), body[:min(40, len(body))])
	}
	status, _, _ = env.get(t, "/static/htmx.min.js")
	if status != http.StatusOK {
		t.Fatalf("htmx = %d", status)
	}
	status, _, _ = env.get(t, "/favicon.ico")
	if status != http.StatusNoContent {
		t.Fatalf("favicon = %d", status)
	}
}

func TestUnknownSiteIs404(t *testing.T) {
	env := newTestEnv(t)
	status, _, _ := env.get(t, "/sites/9999")
	if status != http.StatusNotFound {
		t.Fatalf("status = %d", status)
	}
}

func TestImportCreatesSites(t *testing.T) {
	env := newTestEnv(t)
	form := url.Values{"urls": {"http://127.0.0.1:1/\nhttp://127.0.0.1:2/\nhttp://127.0.0.1:2/"}}
	status, loc := env.post(t, "/import", form)
	if status != http.StatusOK {
		t.Fatalf("status = %d (%s)", status, loc)
	}
	if !strings.Contains(loc, "2 件を追加しました") {
		t.Errorf("the result should report what happened:\n%s", loc)
	}
	status, body, _ := env.get(t, "/sites")
	if status != http.StatusOK {
		t.Fatalf("sites = %d", status)
	}
	if n := strings.Count(body, "127.0.0.1"); n < 2 {
		t.Errorf("sites page shows %d entries:\n%s", n, body)
	}
}

func TestDiagnoseFlow(t *testing.T) {
	env := newTestEnv(t)

	site, _, err := env.store.UpsertSite(context.Background(), modelSite(env.fixture.URL+"/"))
	if err != nil {
		t.Fatalf("UpsertSite: %v", err)
	}

	status, loc := env.post(t, "/sites/"+itoa(site.ID)+"/diagnose", url.Values{})
	if status != http.StatusSeeOther {
		t.Fatalf("status = %d (%s)", status, loc)
	}
	env.jobs.Wait()

	status, body, _ := env.get(t, "/sites/"+itoa(site.ID))
	if status != http.StatusOK {
		t.Fatalf("detail = %d", status)
	}
	for _, want := range []string{"テスト用ページ", "title", "リンク切れ"} {
		if !strings.Contains(body, want) {
			t.Errorf("detail page is missing %q", want)
		}
	}

	status, body, _ = env.get(t, "/jobs/list")
	if status != http.StatusOK {
		t.Fatalf("jobs fragment = %d", status)
	}
	if !strings.Contains(body, "完了") {
		t.Errorf("the job list should show a finished job:\n%s", body)
	}

	// A second run must keep the first one as history.
	env.post(t, "/sites/"+itoa(site.ID)+"/diagnose", url.Values{})
	env.jobs.Wait()
	runs, err := env.store.ListRuns(context.Background(), site.ID, 10)
	if err != nil {
		t.Fatalf("ListRuns: %v", err)
	}
	if len(runs) != 2 {
		t.Fatalf("runs = %d, want 2", len(runs))
	}
}

func TestExportFromWeb(t *testing.T) {
	env := newTestEnv(t)
	env.store.UpsertSite(context.Background(), modelSite(env.fixture.URL+"/"))

	status, body, h := env.get(t, "/export?format=csv")
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	if !strings.HasPrefix(h.Get("Content-Type"), "text/csv") {
		t.Fatalf("content type = %q", h.Get("Content-Type"))
	}
	if !strings.Contains(h.Get("Content-Disposition"), ".csv") {
		t.Fatalf("disposition = %q", h.Get("Content-Disposition"))
	}
	if !strings.Contains(body, "URL") || !strings.Contains(body, "\ufeff") {
		t.Fatalf("csv body = %q", body[:min(80, len(body))])
	}

	if status, body, _ := env.get(t, "/export?format=json"); status != http.StatusOK || !strings.Contains(body, `"tool"`) {
		t.Fatalf("json export = %d", status)
	}
	if status, body, _ := env.get(t, "/export?format=md"); status != http.StatusOK || !strings.Contains(body, "# site-scout レポート") {
		t.Fatalf("md export = %d", status)
	}
	if status, _, _ := env.get(t, "/export?format=xlsx"); status != http.StatusBadRequest {
		t.Fatalf("an unknown format must be a 400, got %d", status)
	}
}

func TestFilterRoundTrip(t *testing.T) {
	values := url.Values{"q": {"example"}, "status": {"ok"}, "min": {"40"}, "max": {"90"}, "sort": {"score"}, "order": {"asc"}, "page": {"3"}}
	f := decodeFilter(values)
	if f.Query != "example" || f.Status != "ok" || f.MinScore == nil || *f.MinScore != 40 || f.MaxScore == nil || *f.MaxScore != 90 {
		t.Fatalf("filter = %+v", f)
	}
	if f.Sort != "score" || f.Order != "asc" || f.Offset != 100 {
		t.Fatalf("filter = %+v", f)
	}
	encoded := encodeFilter(f)
	if encoded.Get("q") != "example" || encoded.Get("status") != "ok" {
		t.Fatalf("encoded = %v", encoded)
	}
	if got := pageURL(encoded, 2); !strings.Contains(got, "page=2") || !strings.Contains(got, "q=example") {
		t.Fatalf("pageURL = %q", got)
	}
	if got := decodeFilter(url.Values{}); got.Limit != pageSize || got.Offset != 0 {
		t.Fatalf("default = %+v", got)
	}
}

func TestPreviewCache(t *testing.T) {
	c := newPreviewCache(time.Minute)
	token := c.put([]collect.Candidate{{URL: "https://example.com/"}})
	if token == "" {
		t.Fatal("empty token")
	}
	if _, ok := c.get(token); !ok {
		t.Fatal("token must resolve")
	}
	if _, ok := c.get("nope"); ok {
		t.Fatal("unknown token must not resolve")
	}
}

func modelSite(rawURL string) model.Site {
	u, _ := normalize.URL(rawURL)
	return model.Site{URL: u, Host: normalize.Host(u), Source: "manual"}
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }
