package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/tonbiattack/site-scout/internal/normalize"
)

// SearXNGProvider queries a self-hosted SearXNG instance through its JSON API.
// It parses only the documented JSON response; scraped HTML is deliberately not
// used, so a layout change on the instance cannot silently break collection.
type SearXNGProvider struct {
	Client Doer
}

// Name implements Provider.
func (*SearXNGProvider) Name() string { return "searxng" }

// Label implements Provider.
func (*SearXNGProvider) Label() string { return "SearXNG（自前の検索・JSON API）" }

// Description implements Provider.
func (*SearXNGProvider) Description() string {
	return "自前で用意した SearXNG の JSON API から候補を集めます。インスタンス URL が必要です（例: http://localhost:8888）。"
}

// Notice implements Provider.
func (*SearXNGProvider) Notice() string {
	return "SearXNG 本体は AGPL の自由ソフトウェアです。JSON API を使うにはインスタンスの settings.yml で search.formats に json を追加してください。公開インスタンスを使う場合はその運営者の規約とレート制限に従ってください。"
}

// Fields implements Provider.
func (*SearXNGProvider) Fields() []string { return []string{"instance", "region", "industry", "keyword", "limit"} }

// Collect implements Provider.
func (p *SearXNGProvider) Collect(ctx context.Context, q Query) ([]Candidate, error) {
	if p.Client == nil {
		return nil, errors.New("HTTP クライアントが設定されていません")
	}
	if strings.TrimSpace(q.Instance) == "" {
		return nil, errors.New("SearXNG のインスタンス URL を指定してください")
	}
	phrase := searxngQuery(q)
	if phrase == "" {
		return nil, errors.New("検索語（地域・業種・キーワード）を指定してください")
	}
	limit := q.NormalizeLimit(20, 100)
	base := strings.TrimRight(strings.TrimSpace(q.Instance), "/")
	if !normalize.IsHTTP(base) {
		return nil, errors.New("インスタンス URL は http:// または https:// で指定してください")
	}
	reqURL := base + "/search?" + url.Values{"q": {phrase}, "format": {"json"}, "language": {"ja"}}.Encode()
	resp, err := p.Client.Do(ctx, "GET", reqURL)
	if err != nil {
		return nil, fmt.Errorf("SearXNG に接続できません: %w", err)
	}
	if resp.Status >= 400 {
		return nil, fmt.Errorf("SearXNG が HTTP %d を返しました（format=json が許可されているか確認してください）", resp.Status)
	}
	cands, err := parseSearxJSON(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("SearXNG の JSON を解析できません（settings.yml の search.formats に json を追加してください）: %w", err)
	}
	if len(cands) == 0 {
		return nil, errors.New("SearXNG から結果が返りませんでした（format=json が有効か、検索語が適切かを確認してください）")
	}
	return dedupe(cands, limit)
}

func parseSearxJSON(data []byte) ([]Candidate, error) {
	var resp struct {
		Results []struct {
			URL    string `json:"url"`
			Title  string `json:"title"`
			Engine string `json:"engine"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, err
	}
	var out []Candidate
	for _, r := range resp.Results {
		if !normalize.IsHTTP(r.URL) {
			continue
		}
		out = append(out, Candidate{URL: r.URL, Name: r.Title, Source: "searxng", SourceRef: r.Engine})
	}
	return out, nil
}

// searxngQuery joins the available fields into a search phrase.
func searxngQuery(q Query) string {
	var parts []string
	for _, s := range []string{q.Region, q.Industry, q.Keyword} {
		if s = strings.TrimSpace(s); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, " ")
}
