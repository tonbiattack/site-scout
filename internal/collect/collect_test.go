package collect

import (
	"context"
	"strings"
	"testing"

	"github.com/tonbiattack/site-scout/internal/safehttp"
)

func testClient(t *testing.T) *safehttp.Client {
	t.Helper()
	o := safehttp.DefaultOptions()
	o.AllowPrivate = true
	o.PerHostDelay = 0
	o.CacheTTL = 0
	o.MaxRetries = 0
	return safehttp.New(o)
}

func TestParseCSVWithHeader(t *testing.T) {
	data := []byte("url,name\nhttps://example.com,Example\nhttps://example.org/,Org\n")
	cands, err := ParseCSV(data)
	if err != nil {
		t.Fatalf("ParseCSV: %v", err)
	}
	if len(cands) != 2 {
		t.Fatalf("cands = %+v", cands)
	}
	if cands[0].URL != "https://example.com" || cands[0].Name != "Example" {
		t.Fatalf("first = %+v", cands[0])
	}
	if cands[0].Source != "csv" {
		t.Fatalf("source = %q", cands[0].Source)
	}
}

func TestParseCSVJapaneseHeaders(t *testing.T) {
	data := []byte("\ufeffサイト名,ホームページ\n架空商事,https://example.jp\n")
	cands, err := ParseCSV(data)
	if err != nil {
		t.Fatalf("ParseCSV: %v", err)
	}
	if len(cands) != 1 {
		t.Fatalf("cands = %+v", cands)
	}
	if cands[0].URL != "https://example.jp" || cands[0].Name != "架空商事" {
		t.Fatalf("cand = %+v", cands[0])
	}
}

func TestParseCSVWithoutHeader(t *testing.T) {
	data := []byte("https://example.com\nhttps://example.org\n")
	cands, err := ParseCSV(data)
	if err != nil {
		t.Fatalf("ParseCSV: %v", err)
	}
	if len(cands) != 2 || cands[0].URL != "https://example.com" {
		t.Fatalf("cands = %+v", cands)
	}
}

func TestParseCSVSkipsBlankAndShortRows(t *testing.T) {
	data := []byte("url,name\n\n,\nhttps://example.com,Example\n")
	cands, err := ParseCSV(data)
	if err != nil {
		t.Fatalf("ParseCSV: %v", err)
	}
	if len(cands) != 1 {
		t.Fatalf("cands = %+v", cands)
	}
}

func TestParseCSVEmpty(t *testing.T) {
	cands, err := ParseCSV([]byte("url,name\n"))
	if err != nil {
		t.Fatalf("ParseCSV: %v", err)
	}
	if len(cands) != 0 {
		t.Fatalf("cands = %+v", cands)
	}
}

func TestParseCSVQuotedField(t *testing.T) {
	data := []byte("url,name\nhttps://example.com,\"架空商事, 東京支社\"\n")
	cands, err := ParseCSV(data)
	if err != nil {
		t.Fatalf("ParseCSV: %v", err)
	}
	if len(cands) != 1 || cands[0].Name != "架空商事, 東京支社" {
		t.Fatalf("cands = %+v", cands)
	}
}

func TestManualProviderDeduplicates(t *testing.T) {
	p := &ManualProvider{}
	cands, err := p.Collect(context.Background(), Query{URLs: []string{
		"https://example.com",
		"https://example.com/",  // duplicate after normalization
		"example.org",           // scheme added
		"javascript:alert(1)",   // rejected
		"",                      // ignored
	}})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(cands) != 2 {
		t.Fatalf("cands = %+v", cands)
	}
	// Both spellings normalize to the same site, so only the first is kept.
	if !strings.HasPrefix(cands[0].URL, "https://example.com") || !strings.HasPrefix(cands[1].URL, "https://example.org") {
		t.Fatalf("cands = %+v", cands)
	}
}

func TestManualProviderRejectsEmpty(t *testing.T) {
	p := &ManualProvider{}
	if _, err := p.Collect(context.Background(), Query{}); err == nil {
		t.Fatal("empty input must be an error")
	}
}

func TestRegistry(t *testing.T) {
	r := NewRegistry(testClient(t), "site-scout-test")
	names := r.Names()
	want := []string{"csv", "manual", "osm", "searxng"} // Names() is sorted
	if len(names) != len(want) {
		t.Fatalf("names = %v", names)
	}
	for i, n := range want {
		if names[i] != n {
			t.Fatalf("names = %v, want %v", names, want)
		}
		if _, ok := r.Get(n); !ok {
			t.Fatalf("provider %q missing", n)
		}
	}
	if _, ok := r.Get("crawl"); ok {
		t.Fatal("the scraping provider must not be registered")
	}
	for _, p := range r.All() {
		if p.Label() == "" || p.Description() == "" || len(p.Fields()) == 0 {
			t.Errorf("provider %q is missing documentation fields", p.Name())
		}
	}
}

func TestNormalizeLimit(t *testing.T) {
	q := Query{}
	if got := q.NormalizeLimit(20, 100); got != 20 {
		t.Errorf("default = %d", got)
	}
	q.Limit = 5
	if got := q.NormalizeLimit(20, 100); got != 5 {
		t.Errorf("explicit = %d", got)
	}
	q.Limit = 1000
	if got := q.NormalizeLimit(20, 100); got != 100 {
		t.Errorf("clamped = %d", got)
	}
	q.Limit = -3
	if got := q.NormalizeLimit(20, 100); got != 20 {
		t.Errorf("negative = %d", got)
	}
}

func TestRegionCandidates(t *testing.T) {
	got := regionCandidates("東京都渋谷区")
	if len(got) < 2 || got[0] != "東京都渋谷区" {
		t.Fatalf("got = %v", got)
	}
	found := false
	for _, c := range got {
		if c == "渋谷区" {
			found = true
		}
	}
	if !found {
		t.Fatalf("a less specific fallback is missing: %v", got)
	}
	if got := regionCandidates("  渋谷区  "); len(got) != 1 || got[0] != "渋谷区" {
		t.Fatalf("trim = %v", got)
	}
}

func TestBuildQueryUsesIndustryTags(t *testing.T) {
	p := &OSMProvider{}
	q := p.buildQuery("渋谷区", "カフェ", "", 30)
	if !strings.Contains(q, "area[\"name\"~\"渋谷区\"]") {
		t.Errorf("area clause missing:\n%s", q)
	}
	if !strings.Contains(q, "amenity") {
		t.Errorf("industry tag missing:\n%s", q)
	}
	if !strings.Contains(q, "out tags center 30;") {
		t.Errorf("limit clause missing:\n%s", q)
	}
	q = p.buildQuery("渋谷区", "", "整体", 10)
	if !strings.Contains(q, "name") || !strings.Contains(q, "整体") {
		t.Errorf("keyword clause missing:\n%s", q)
	}
}

func TestParseOverpass(t *testing.T) {
	data := []byte(`{"elements":[
		{"type":"node","id":1,"tags":{"name":"架空カフェ","website":"https://example.com"}},
		{"type":"way","id":2,"tags":{"name":"架空歯科","contact:website":"example.org","name:ja":"架空歯科医院"}},
		{"type":"node","id":3,"tags":{"name":"Web サイトなし"}}
	]}`)
	cands, err := ParseOverpass(data)
	if err != nil {
		t.Fatalf("ParseOverpass: %v", err)
	}
	if len(cands) != 2 {
		t.Fatalf("cands = %+v", cands)
	}
	if cands[0].URL != "https://example.com" || cands[0].Name != "架空カフェ" {
		t.Fatalf("first = %+v", cands[0])
	}
	if cands[1].URL != "https://example.org" || cands[1].Name != "架空歯科医院" {
		t.Fatalf("second = %+v", cands[1])
	}
	if !strings.HasPrefix(cands[0].SourceRef, "osm:") {
		t.Fatalf("source ref = %q", cands[0].SourceRef)
	}
}

func TestParseOverpassInvalid(t *testing.T) {
	if _, err := ParseOverpass([]byte("not json")); err == nil {
		t.Fatal("invalid JSON must be an error")
	}
}

func TestOSMCollectRequiresInput(t *testing.T) {
	p := &OSMProvider{Client: testClient(t)}
	if _, err := p.Collect(context.Background(), Query{Industry: "カフェ"}); err == nil {
		t.Fatal("region is required")
	}
	if _, err := p.Collect(context.Background(), Query{Region: "渋谷区"}); err == nil {
		t.Fatal("industry or keyword is required")
	}
}

func TestSearXNGRejectsMissingInstance(t *testing.T) {
	p := &SearXNGProvider{Client: testClient(t)}
	if _, err := p.Collect(context.Background(), Query{Keyword: "カフェ"}); err == nil {
		t.Fatal("instance is required")
	}
	if _, err := p.Collect(context.Background(), Query{Instance: "javascript:alert(1)", Keyword: "x"}); err == nil {
		t.Fatal("a non-http instance must be rejected")
	}
}

func TestParseSearxJSONSkipsNonHTTP(t *testing.T) {
	data := []byte(`{"results":[
		{"url":"https://example.com","title":"Example","engine":"duckduckgo"},
		{"url":"ftp://example.com","title":"FTP"},
		{"url":"https://example.org","title":"Org","engine":"google"}
	]}`)
	cands, err := parseSearxJSON(data)
	if err != nil {
		t.Fatalf("parseSearxJSON: %v", err)
	}
	if len(cands) != 2 {
		t.Fatalf("cands = %+v", cands)
	}
	if cands[0].Source != "searxng" || cands[0].SourceRef != "duckduckgo" {
		t.Fatalf("cand = %+v", cands[0])
	}
}

func TestSearxngQuery(t *testing.T) {
	q := Query{Region: "渋谷区", Industry: "カフェ", Keyword: "  "}
	if got := searxngQuery(q); got != "渋谷区 カフェ" {
		t.Fatalf("query = %q", got)
	}
	if got := searxngQuery(Query{}); got != "" {
		t.Fatalf("empty query = %q", got)
	}
}
