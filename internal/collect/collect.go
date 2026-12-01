// Package collect gathers candidate website URLs from sources that require no
// paid API or API key. Every provider declares its legal/ToS notice so the UI
// and the README can show where the data came from and under what terms.
package collect

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/tonbiattack/site-scout/internal/normalize"
	"github.com/tonbiattack/site-scout/internal/safehttp"
)

// Candidate is one collected website before it is stored.
type Candidate struct {
	URL       string
	Name      string
	Source    string
	SourceRef string
}

// Query is the user input shared by all providers. Each provider uses only the
// fields it needs; the UI shows the relevant ones.
type Query struct {
	Region   string
	Industry string
	Keyword  string
	Limit    int
	URLs     []string
	CSVData  []byte
	Instance string
}

// NormalizeLimit clamps the requested limit to a safe range.
func (q Query) NormalizeLimit(def, max int) int {
	if q.Limit <= 0 {
		return def
	}
	if q.Limit > max {
		return max
	}
	return q.Limit
}

// Provider is one swappable collection source.
type Provider interface {
	// Name is the stable id used on the command line and in the DB.
	Name() string
	// Label is the Japanese name shown in the UI.
	Label() string
	// Description explains what the provider does.
	Description() string
	// Notice describes the terms of use and legal risk of the source.
	Notice() string
	// Fields lists the Query fields the provider reads.
	Fields() []string
	// Collect returns at most Query.Limit fresh candidates.
	Collect(ctx context.Context, q Query) ([]Candidate, error)
}

// Doer is the minimal HTTP surface the network providers need.
type Doer interface {
	Do(ctx context.Context, method, rawURL string) (*safehttp.Response, error)
}

// Registry holds the available providers in display order.
type Registry struct {
	order []string
	by    map[string]Provider
}

// NewRegistry builds the default provider set.
func NewRegistry(client Doer, ua string) *Registry {
	r := &Registry{by: map[string]Provider{}}
	for _, p := range []Provider{
		&ManualProvider{},
		&CSVProvider{},
		&OSMProvider{Client: client, UserAgent: ua},
		&SearXNGProvider{Client: client},
	} {
		r.Add(p)
	}
	return r
}

// Add registers a provider.
func (r *Registry) Add(p Provider) {
	if _, ok := r.by[p.Name()]; !ok {
		r.order = append(r.order, p.Name())
	}
	r.by[p.Name()] = p
}

// Get returns a provider by name.
func (r *Registry) Get(name string) (Provider, bool) {
	p, ok := r.by[name]
	return p, ok
}

// All returns providers in display order.
func (r *Registry) All() []Provider {
	out := make([]Provider, 0, len(r.order))
	for _, n := range r.order {
		if p, ok := r.by[n]; ok {
			out = append(out, p)
		}
	}
	return out
}

// Names returns the provider ids.
func (r *Registry) Names() []string {
	out := append([]string(nil), r.order...)
	sort.Strings(out)
	return out
}

// dedupe normalizes candidates, drops invalid and repeated URLs and applies
// the limit. The first occurrence wins so providers can order by relevance.
func dedupe(cands []Candidate, limit int) ([]Candidate, error) {
	seen := map[string]bool{}
	out := make([]Candidate, 0, len(cands))
	for _, c := range cands {
		u, err := normalize.URL(c.URL)
		if err != nil || !normalize.IsHTTP(u) {
			continue
		}
		if seen[u] {
			continue
		}
		seen[u] = true
		c.URL = u
		out = append(out, c)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

// ManualProvider accepts URLs typed by the operator.
type ManualProvider struct{}

// Name implements Provider.
func (*ManualProvider) Name() string { return "manual" }

// Label implements Provider.
func (*ManualProvider) Label() string { return "URL 直接入力" }

// Description implements Provider.
func (*ManualProvider) Description() string {
	return "調べたいサイトの URL を改行またはカンマ区切りで入力します。"
}

// Notice implements Provider.
func (*ManualProvider) Notice() string {
	return "自分が入力した URL のみを対象にします。第三者のサイトを診断する場合は、そのサイトの利用規約とアクセス頻度の常識に従ってください。"
}

// Fields implements Provider.
func (*ManualProvider) Fields() []string { return []string{"urls"} }

// Collect implements Provider.
func (p *ManualProvider) Collect(_ context.Context, q Query) ([]Candidate, error) {
	var out []Candidate
	for _, raw := range q.URLs {
		for _, part := range splitList(raw) {
			out = append(out, Candidate{URL: part, Source: p.Name()})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("URL が指定されていません")
	}
	return dedupe(out, q.NormalizeLimit(200, 1000))
}

// CSVProvider imports a CSV file with a URL column.
type CSVProvider struct{}

// Name implements Provider.
func (*CSVProvider) Name() string { return "csv" }

// Label implements Provider.
func (*CSVProvider) Label() string { return "CSV 一括取り込み" }

// Description implements Provider.
func (*CSVProvider) Description() string {
	return "url（または website / link）列を持つ CSV を取り込みます。ヘッダーが無い場合は 1 列目を URL として扱います。"
}

// Notice implements Provider.
func (*CSVProvider) Notice() string {
	return "取り込む CSV の内容については利用者の責任で確認してください。URL 以外の列は無視されます。"
}

// Fields implements Provider.
func (*CSVProvider) Fields() []string { return []string{"csv"} }

// Collect implements Provider.
func (p *CSVProvider) Collect(_ context.Context, q Query) ([]Candidate, error) {
	if len(q.CSVData) == 0 {
		return nil, errors.New("CSV が指定されていません")
	}
	cands, err := ParseCSV(q.CSVData)
	if err != nil {
		return nil, err
	}
	if len(cands) == 0 {
		return nil, errors.New("CSV から URL を 1 件も読み取れませんでした")
	}
	return dedupe(cands, q.NormalizeLimit(500, 5000))
}

// ParseCSV extracts URL candidates from CSV bytes. It tolerates BOM, CRLF and
// a missing header row.
func ParseCSV(data []byte) ([]Candidate, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	if !utf8.Valid(data) {
		return nil, errors.New("CSV は UTF-8 で保存してください（Excel の場合は「CSV UTF-8」形式）")
	}
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	r.TrimLeadingSpace = true
	rows, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("CSV を解析できません: %w", err)
	}
	if len(rows) == 0 {
		return nil, errors.New("CSV が空です")
	}
	urlCol, nameCol := -1, -1
	header := rows[0]
	for i, h := range header {
		h = strings.ToLower(strings.TrimSpace(h))
		h = strings.TrimSuffix(h, "（任意）")
		switch h {
		case "url", "urls", "website", "webサイト", "ウェブサイト", "site", "サイト", "サイトurl",
			"link", "リンク", "ホームページ", "ホームページurl", "hp", "url（サイト）":
			if urlCol < 0 {
				urlCol = i
			}
		case "name", "company", "title", "名称", "サイト名", "会社名", "企業名", "事業者名",
			"店舗名", "店名", "タイトル":
			if nameCol < 0 {
				nameCol = i
			}
		}
	}
	start := 0
	if urlCol < 0 {
		// No recognizable header: treat every row as data and use column 0.
		urlCol = 0
	} else {
		start = 1
	}
	var out []Candidate
	for i := start; i < len(rows); i++ {
		row := rows[i]
		if urlCol >= len(row) {
			continue
		}
		raw := strings.TrimSpace(row[urlCol])
		if raw == "" {
			continue
		}
		name := ""
		if nameCol >= 0 && nameCol < len(row) {
			name = strings.TrimSpace(row[nameCol])
		}
		out = append(out, Candidate{URL: raw, Name: name, Source: "csv", SourceRef: fmt.Sprintf("row %d", i+1)})
	}
	return out, nil
}

// splitList splits a free-form text field on newlines, commas and semicolons.
func splitList(s string) []string {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';' || r == '\u3001'
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// ReadAllLines is a small helper used by the CLI for URL list files.
func ReadAllLines(r io.Reader) []string {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		if s := strings.TrimSpace(sc.Text()); s != "" && !strings.HasPrefix(s, "#") {
			out = append(out, s)
		}
	}
	return out
}
