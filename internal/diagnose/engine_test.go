package diagnose

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tonbiattack/site-scout/internal/model"
	"github.com/tonbiattack/site-scout/internal/safehttp"
)

func testClient(t *testing.T) *safehttp.Client {
	t.Helper()
	o := safehttp.DefaultOptions()
	o.AllowPrivate = true
	o.PerHostDelay = 0
	o.CacheTTL = 0
	o.MaxRetries = 0
	o.Timeout = 3 * time.Second
	return safehttp.New(o)
}

func newEngine(t *testing.T, maxLinks int) *Engine {
	t.Helper()
	return New(testClient(t), Options{
		MaxLinks:        maxLinks,
		LinkConcurrency: 2,
		LinkTimeout:     time.Second,
		LighthouseMode:  LighthouseOff,
	}, nil)
}

func find(findings []model.Finding, code string) *model.Finding {
	for i := range findings {
		if findings[i].Code == code {
			return &findings[i]
		}
	}
	return nil
}

func TestComputeScoreIgnoresSkippedChecks(t *testing.T) {
	findings := []model.Finding{
		{Category: model.CategoryContent, Code: "a", Status: model.FindingPass, Weight: 10},
		{Category: model.CategoryContent, Code: "b", Status: model.FindingFail, Weight: 10},
		{Category: model.CategoryContent, Code: "c", Status: model.FindingSkip, Weight: 50},
		{Category: model.CategoryContent, Code: "d", Status: model.FindingError, Weight: 50},
	}
	score, cats := ComputeScore(findings)
	if score != 50 {
		t.Fatalf("score = %d, want 50 (skip/error must not count)", score)
	}
	if cats[model.CategoryContent] != 50 {
		t.Fatalf("category score = %d", cats[model.CategoryContent])
	}
}

func TestComputeScoreWeightsCategories(t *testing.T) {
	findings := []model.Finding{
		{Category: model.CategoryReachability, Code: "a", Status: model.FindingPass, Weight: 30},
		{Category: model.CategoryContent, Code: "b", Status: model.FindingFail, Weight: 25},
	}
	score, cats := ComputeScore(findings)
	// (100*30 + 0*25) / (30+25) = 54.5 -> 55
	if score != 55 {
		t.Fatalf("score = %d, want 55", score)
	}
	if cats[model.CategoryReachability] != 100 || cats[model.CategoryContent] != 0 {
		t.Fatalf("categories = %v", cats)
	}
}

func TestComputeScoreWarnCountsHalf(t *testing.T) {
	findings := []model.Finding{
		{Category: model.CategorySecurity, Code: "a", Status: model.FindingWarn, Weight: 20},
		{Category: model.CategorySecurity, Code: "b", Status: model.FindingPass, Weight: 20},
	}
	score, _ := ComputeScore(findings)
	if score != 75 {
		t.Fatalf("score = %d, want 75", score)
	}
}

func TestComputeScoreEmpty(t *testing.T) {
	score, cats := ComputeScore(nil)
	if score != 0 || len(cats) != 0 {
		t.Fatalf("score=%d cats=%v", score, cats)
	}
}

func TestGradeFromScore(t *testing.T) {
	cases := map[int]string{100: "A", 90: "A", 89: "B", 80: "B", 79: "C", 70: "C", 69: "D", 60: "D", 59: "F", 0: "F"}
	for score, want := range cases {
		if got := model.GradeFromScore(score); got != want {
			t.Errorf("GradeFromScore(%d) = %q, want %q", score, got, want)
		}
	}
}

const goodPage = `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<title>フィクスチャ株式会社 | 地域密着のものづくり</title>
<meta name="description" content="フィクスチャ株式会社は地域密着でものづくりを行う架空の企業です。診断ツールの動作確認だけに使います。">
<meta name="viewport" content="width=device-width, initial-scale=1">
</head>
<body>
<h1>フィクスチャ株式会社</h1>
<h2>事業内容</h2>
<p>本文です。地域の中小企業向けに、Web サイトの診断と改善提案を行う架空の会社です。このページはテスト用のフィクスチャで、十分な文字数を確保するために文章を繰り返します。</p>
<p>地域の中小企業向けに、Web サイトの診断と改善提案を行う架空の会社です。文章量の判定を確認するため、もう一度同じ説明を書いています。</p>
<a href="/about.html">会社概要</a>
<img src="/logo.png" alt="ロゴ">
</body>
</html>`

func TestEngineRunOnGoodPage(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(goodPage))
	})
	mux.HandleFunc("/about.html", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte("<html><head><title>会社概要</title></head><body><h1>会社概要</h1></body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	e := newEngine(t, 3)
	site := model.Site{ID: 1, URL: srv.URL + "/", Host: "127.0.0.1"}
	run := e.Run(context.Background(), site)

	if run.Status != model.StatusOK {
		t.Fatalf("status = %s (%s)", run.Status, run.Error)
	}
	if run.Score == nil {
		t.Fatal("a diagnosed run must have a score")
	}
	if run.Grade == "" {
		t.Fatal("grade must be set")
	}
	if run.HTTPStatus != 200 {
		t.Fatalf("http status = %d", run.HTTPStatus)
	}
	if len(run.Findings) < 20 {
		t.Fatalf("expected a full set of findings, got %d", len(run.Findings))
	}

	status := find(run.Findings, "reachability.status")
	if status == nil || status.Status != model.FindingPass {
		t.Fatalf("reachability.status = %+v", status)
	}
	title := find(run.Findings, "content.title")
	if title == nil || title.Status != model.FindingPass {
		t.Fatalf("content.title = %+v", title)
	}
	viewport := find(run.Findings, "content.viewport")
	if viewport == nil || viewport.Status != model.FindingPass {
		t.Fatalf("content.viewport = %+v", viewport)
	}
	alt := find(run.Findings, "a11y.img_alt")
	if alt == nil || alt.Status != model.FindingPass {
		t.Fatalf("a11y.img_alt = %+v", alt)
	}
	https := find(run.Findings, "reachability.https")
	if https == nil || https.Status != model.FindingFail {
		t.Fatalf("reachability.https = %+v", https)
	}
	broken := find(run.Findings, "links.broken")
	if broken == nil {
		t.Fatal("links.broken finding missing")
	}
	if broken.Status != model.FindingPass {
		t.Fatalf("the single link exists, links.broken = %+v", broken)
	}
	for _, f := range run.Findings {
		if f.Status == model.FindingPass || f.Status == model.FindingWarn || f.Status == model.FindingFail {
			if f.Message == "" {
				t.Errorf("%s has no message", f.Code)
			}
		}
	}
}

func TestEngineRunFindsBrokenLink(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(`<html lang="ja"><head><title>リンク切れのページ</title></head><body>
<h1>リンク切れ</h1><a href="/missing.html">存在しないページ</a></body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	e := newEngine(t, 5)
	run := e.Run(context.Background(), model.Site{ID: 1, URL: srv.URL + "/"})
	if run.Status != model.StatusOK {
		t.Fatalf("status = %s (%s)", run.Status, run.Error)
	}
	if len(run.Links) != 1 {
		t.Fatalf("links = %+v", run.Links)
	}
	if run.Links[0].OK {
		t.Fatalf("the 404 link must be recorded as broken: %+v", run.Links[0])
	}
	broken := find(run.Findings, "links.broken")
	if broken == nil || broken.Status != model.FindingFail {
		t.Fatalf("links.broken = %+v", broken)
	}
}

func TestEngineUnreachableHasNoScore(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close() // nothing listens on that port any more

	e := newEngine(t, 0)
	run := e.Run(context.Background(), model.Site{ID: 1, URL: url + "/"})
	if run.Status != model.StatusUnreachable {
		t.Fatalf("status = %s, want unreachable (%s)", run.Status, run.Error)
	}
	if run.Score != nil {
		t.Fatalf("an unreachable site must not be scored: %d", *run.Score)
	}
	if run.Grade != "" {
		t.Fatalf("grade = %q", run.Grade)
	}
	f := find(run.Findings, "reachability.fetch")
	if f == nil {
		t.Fatal("reachability.fetch finding missing")
	}
	if f.Status != model.FindingError {
		t.Fatalf("fetch finding status = %s", f.Status)
	}
	if !strings.Contains(f.Message, "接続") && !strings.Contains(f.Message, "解決") {
		t.Errorf("message should explain the failure: %q", f.Message)
	}
}

func TestEngineCanceled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()

	e := newEngine(t, 0)
	run := e.Run(ctx, model.Site{ID: 1, URL: srv.URL + "/"})
	if run.Status != model.StatusCanceled {
		t.Fatalf("status = %s, want canceled (%s)", run.Status, run.Error)
	}
}

func TestEngineSkipsLighthouseWhenAbsent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(goodPage))
	}))
	defer srv.Close()

	e := New(testClient(t), Options{MaxLinks: 0, LighthouseMode: LighthouseAuto}, nil)
	run := e.Run(context.Background(), model.Site{ID: 1, URL: srv.URL + "/"})
	// No runner at all: performance must simply not be scored.
	if run.Status != model.StatusOK {
		t.Fatalf("status = %s", run.Status)
	}
	for _, f := range run.Findings {
		if f.Code == "perf.lighthouse" && f.Status != model.FindingSkip {
			t.Fatalf("lighthouse finding = %+v", f)
		}
	}
}
