package fetch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tonbiattack/site-scout/internal/safehttp"
)

const fixtureHTML = `<!doctype html>
<html lang="ja">
<head>
  <meta charset="utf-8">
  <title>フィクスチャ株式会社 | 地域のものづくり</title>
  <meta name="description" content="テスト用の説明文です。">
  <meta name="keywords" content="テスト,フィクスチャ">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="index,follow">
  <link rel="canonical" href="https://example.com/">
  <meta property="og:title" content="OG タイトル">
  <meta name="twitter:card" content="summary">
  <script type="application/ld+json">{"@type":"Organization"}</script>
</head>
<body>
  <h1>見出し 1</h1>
  <h2>見出し 2</h2>
  <h4>飛んだ見出し</h4>
  <p>本文です。これはテスト用のページで、文字数と見出し構造を確認するために書いています。</p>
  <a href="/about">会社概要</a>
  <a href="https://example.org/x" rel="nofollow noopener" aria-label="外部サイト">外部</a>
  <a href="javascript:void(0)">JS</a>
  <img src="/logo.png" alt="ロゴ" width="120" height="40">
  <img src="/deco.png" alt="">
  <img src="/noalt.png">
  <iframe src="https://www.youtube.com/embed/x" title="紹介動画"></iframe>
  <form action="/search"></form>
</body>
</html>`

func TestParseHTML(t *testing.T) {
	doc, err := ParseHTML([]byte(fixtureHTML))
	if err != nil {
		t.Fatalf("ParseHTML: %v", err)
	}
	if doc.Title != "フィクスチャ株式会社 | 地域のものづくり" {
		t.Errorf("title = %q", doc.Title)
	}
	if doc.MetaDescription != "テスト用の説明文です。" {
		t.Errorf("description = %q", doc.MetaDescription)
	}
	if doc.Viewport == "" || doc.Lang != "ja" {
		t.Errorf("viewport=%q lang=%q", doc.Viewport, doc.Lang)
	}
	if doc.Canonical != "https://example.com/" {
		t.Errorf("canonical = %q", doc.Canonical)
	}
	if len(doc.H1) != 1 || doc.H1[0] != "見出し 1" {
		t.Errorf("h1 = %v", doc.H1)
	}
	if len(doc.Headings) != 3 {
		t.Errorf("headings = %v", doc.Headings)
	}
	if doc.OG["og:title"] != "OG タイトル" {
		t.Errorf("og:title = %q", doc.OG["og:title"])
	}
	if doc.Twitter["twitter:card"] != "summary" {
		t.Errorf("twitter:card = %q", doc.Twitter["twitter:card"])
	}
	if len(doc.JSONLD) != 1 || !strings.Contains(doc.JSONLD[0], "Organization") {
		t.Errorf("jsonld = %v", doc.JSONLD)
	}
	if len(doc.Links) != 3 {
		t.Fatalf("links = %v", doc.Links)
	}
	if doc.Links[1].Rel != "nofollow noopener" || !doc.Links[1].NoFollow {
		t.Errorf("rel/noFollow = %q", doc.Links[1].Rel)
	}
	if doc.Links[1].AriaLabel != "外部サイト" {
		t.Errorf("aria-label = %q", doc.Links[1].AriaLabel)
	}
	if len(doc.Images) != 3 {
		t.Fatalf("images = %v", doc.Images)
	}
	if !doc.Images[0].HasAlt || doc.Images[0].Alt != "ロゴ" || doc.Images[0].Width != "120" {
		t.Errorf("first image = %+v", doc.Images[0])
	}
	if doc.Images[2].HasAlt {
		t.Error("the third image has no alt attribute")
	}
	if len(doc.IFrames) != 1 || doc.IFrames[0].Title != "紹介動画" {
		t.Errorf("iframes = %+v", doc.IFrames)
	}
	if doc.Forms != 1 {
		t.Errorf("forms = %d", doc.Forms)
	}
	if doc.TextLength == 0 || doc.WordCount == 0 {
		t.Errorf("text length/word count = %d/%d", doc.TextLength, doc.WordCount)
	}
}

func TestParseHTMLShiftJIS(t *testing.T) {
	// "テスト" in Shift_JIS, declared through the meta tag.
	test := []byte{0x83, 0x65, 0x83, 0x58, 0x83, 0x67}
	var b []byte
	b = append(b, `<html><head><meta charset="shift_jis"><title>`...)
	b = append(b, test...)
	b = append(b, `</title></head><body><h1>`...)
	b = append(b, test...)
	b = append(b, `</h1></body></html>`...)

	doc, err := ParseHTML(b)
	if err != nil {
		t.Fatalf("ParseHTML: %v", err)
	}
	if doc.Title != "テスト" {
		t.Errorf("title = %q, want テスト", doc.Title)
	}
	if len(doc.H1) != 1 || doc.H1[0] != "テスト" {
		t.Errorf("h1 = %v", doc.H1)
	}
}

func TestParseHTMLEmpty(t *testing.T) {
	doc, err := ParseHTML(nil)
	if err != nil {
		t.Fatalf("ParseHTML(nil): %v", err)
	}
	if doc == nil {
		t.Fatal("doc must not be nil")
	}
}

func TestFetchNonHTMLKeepsDocNil(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pdf")
		w.Write([]byte("%PDF-1.4"))
	}))
	defer srv.Close()

	o := safehttp.DefaultOptions()
	o.AllowPrivate = true
	o.PerHostDelay = 0
	o.CacheTTL = 0
	c := safehttp.New(o)

	page, err := Fetch(context.Background(), c, srv.URL)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if page.Doc != nil {
		t.Fatal("a PDF must not produce a parsed document")
	}
	if page.ContentType == "" {
		t.Error("content type must still be recorded so the UI can explain the skip")
	}
}

func TestFetchFullPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Server", "fixture")
		w.Write([]byte(fixtureHTML))
	}))
	defer srv.Close()

	o := safehttp.DefaultOptions()
	o.AllowPrivate = true
	o.PerHostDelay = 0
	o.CacheTTL = 0
	c := safehttp.New(o)

	page, err := Fetch(context.Background(), c, srv.URL)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if page.Status != 200 || page.Doc == nil {
		t.Fatalf("status=%d doc=%v", page.Status, page.Doc)
	}
	if page.ContentType == "" {
		t.Error("content type must be recorded")
	}
	if len(page.Body) == 0 {
		t.Error("body must be kept for re-parsing")
	}
}

func TestFixtureFileRoundTrip(t *testing.T) {
	// The repository keeps the fixture used by the CLI smoke test; parsing it
	// here keeps the two in sync.
	path := filepath.Join("..", "..", "testdata", "fixture", "index.html")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("fixture not found: %v", err)
	}
	doc, err := ParseHTML(data)
	if err != nil {
		t.Fatalf("ParseHTML: %v", err)
	}
	if doc.Title == "" || len(doc.H1) == 0 {
		t.Fatalf("fixture parsed empty: title=%q h1=%v", doc.Title, doc.H1)
	}
}
