package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// DefaultOverpassEndpoint is the public instance used when no other endpoint
// is configured. Operators can point it at their own Overpass instance.
const DefaultOverpassEndpoint = "https://overpass-api.de/api/interpreter"

// OSMProvider collects business websites from OpenStreetMap via Overpass.
// OSM is ODbL licensed, needs no API key and explicitly permits this kind of
// query when the usage policy (attribution, low volume) is respected.
type OSMProvider struct {
	Client    Doer
	UserAgent string
	Endpoint  string
}

// Name implements Provider.
func (*OSMProvider) Name() string { return "osm" }

// Label implements Provider.
func (*OSMProvider) Label() string { return "OpenStreetMap（地域×業種）" }

// Description implements Provider.
func (*OSMProvider) Description() string {
	return "OpenStreetMap の POI から website タグを持つ候補を集めます。地域と業種（またはキーワード）を指定してください。API キーは不要です。"
}

// Notice implements Provider.
func (*OSMProvider) Notice() string {
	return "データは © OpenStreetMap contributors（ODbL）。公共の Overpass API は 1 日あたりの利用量に上限があり、短時間の連続実行は制限されます。本ツールは 1 回の実行で 1 クエリのみ送ります。"
}

// Fields implements Provider.
func (*OSMProvider) Fields() []string { return []string{"region", "industry", "keyword", "limit"} }

// osmFilter is one tag constraint (key = value, or key only for any value).
type osmFilter struct {
	Key   string
	Value string
}

var industryFilters = map[string][]osmFilter{
	"飲食":    {{"amenity", "restaurant"}, {"amenity", "cafe"}, {"amenity", "fast_food"}},
	"レストラン": {{"amenity", "restaurant"}},
	"restaurant": {{"amenity", "restaurant"}},
	"カフェ":   {{"amenity", "cafe"}},
	"cafe":    {{"amenity", "cafe"}},
	"居酒屋":   {{"amenity", "bar"}, {"amenity", "pub"}},
	"bar":     {{"amenity", "bar"}},
	"美容室":   {{"shop", "hairdresser"}},
	"美容":    {{"shop", "hairdresser"}, {"shop", "beauty"}},
	"hairdresser": {{"shop", "hairdresser"}},
	"理容":    {{"shop", "hairdresser"}},
	"歯科":    {{"amenity", "dentist"}},
	"dentist": {{"amenity", "dentist"}},
	"クリニック": {{"amenity", "clinic"}, {"amenity", "doctors"}},
	"医院":    {{"amenity", "clinic"}, {"amenity", "doctors"}},
	"病院":    {{"amenity", "hospital"}},
	"hospital": {{"amenity", "hospital"}},
	"ホテル":   {{"tourism", "hotel"}, {"tourism", "guest_house"}},
	"hotel":   {{"tourism", "hotel"}},
	"旅館":    {{"tourism", "guest_house"}},
	"不動産":   {{"office", "estate_agent"}},
	"estate":  {{"office", "estate_agent"}},
	"工務店":   {{"craft", "builder"}, {"office", "construction_company"}},
	"建設":    {{"office", "construction_company"}, {"craft", "builder"}},
	"学習塾":   {{"amenity", "prep_school"}, {"office", "educational_institution"}},
	"塾":     {{"amenity", "prep_school"}},
	"学校":    {{"amenity", "school"}},
	"自動車":   {{"shop", "car"}},
	"車":     {{"shop", "car"}},
	"花屋":    {{"shop", "florist"}},
	"パン屋":   {{"shop", "bakery"}},
	"小売":    {{"shop", ""}},
	"商店":    {{"shop", ""}},
	"retail": {{"shop", ""}},
	"クリーニング": {{"shop", "dry_cleaning"}},
	"整体":    {{"shop", "massage"}, {"healthcare", "physiotherapist"}},
}

func filtersFor(industry, keyword string) []osmFilter {
	ind := strings.ToLower(strings.TrimSpace(industry))
	if f, ok := industryFilters[ind]; ok {
		return f
	}
	for k, f := range industryFilters {
		if k != "" && (strings.Contains(ind, k) || strings.Contains(k, ind)) {
			return f
		}
	}
	return nil
}

// regionCandidates returns lookups from most to least specific so that
// "東京都渋谷区" still finds the OSM area named "渋谷区".
func regionCandidates(region string) []string {
	region = strings.TrimSpace(region)
	if region == "" {
		return nil
	}
	out := []string{region}
	for _, sep := range []string{"都", "道", "府", "県"} {
		if i := strings.Index(region, sep); i >= 0 && i+len(sep) < len(region) {
			rest := strings.TrimSpace(region[i+len(sep):])
			if rest != "" && rest != region {
				out = append(out, rest)
			}
		}
	}
	if parts := strings.Fields(region); len(parts) > 1 {
		out = append(out, strings.Join(parts, ""))
	}
	return out
}

func (p *OSMProvider) buildQuery(region, industry, keyword string, limit int) string {
	var b strings.Builder
	b.WriteString("[out:json][timeout:60];\n")
	fmt.Fprintf(&b, "area[\"name\"~%q][\"boundary\"=\"administrative\"]->.a;\n", region)
	b.WriteString("(\n")
	filters := filtersFor(industry, keyword)
	kw := strings.TrimSpace(keyword)
	switch {
	case len(filters) > 0 && kw != "":
		for _, f := range filters {
			fmt.Fprintf(&b, "  nwr[%q=%q][\"name\"~%q,i](area.a);\n", f.Key, f.Value, kw)
		}
	case len(filters) > 0:
		for _, f := range filters {
			if f.Value == "" {
				fmt.Fprintf(&b, "  nwr[%q](area.a);\n", f.Key)
				continue
			}
			fmt.Fprintf(&b, "  nwr[%q=%q](area.a);\n", f.Key, f.Value)
		}
	case kw != "":
		fmt.Fprintf(&b, "  nwr[\"name\"~%q,i](area.a);\n", kw)
	default:
		fmt.Fprintf(&b, "  nwr[\"name\"~%q,i](area.a);\n", region)
	}
	b.WriteString(");\n")
	fmt.Fprintf(&b, "out tags center %d;\n", limit)
	return b.String()
}

type overpassResponse struct {
	Elements []struct {
		Type string            `json:"type"`
		ID   int64             `json:"id"`
		Tags map[string]string `json:"tags"`
	} `json:"elements"`
	Remark string `json:"remark"`
}

// Collect implements Provider. It retries with a less specific region name
// when the first area lookup yields nothing.
func (p *OSMProvider) Collect(ctx context.Context, q Query) ([]Candidate, error) {
	if p.Client == nil {
		return nil, errors.New("HTTP クライアントが設定されていません")
	}
	region := strings.TrimSpace(q.Region)
	if region == "" {
		return nil, errors.New("地域を指定してください（例: 東京都渋谷区）")
	}
	if strings.TrimSpace(q.Industry) == "" && strings.TrimSpace(q.Keyword) == "" {
		return nil, errors.New("業種またはキーワードを指定してください")
	}
	limit := q.NormalizeLimit(50, 300)
	endpoint := p.Endpoint
	if endpoint == "" {
		endpoint = DefaultOverpassEndpoint
	}
	var lastErr error
	for _, cand := range regionCandidates(region) {
		query := p.buildQuery(cand, q.Industry, q.Keyword, limit)
		reqURL := endpoint + "?data=" + url.QueryEscape(query)
		resp, err := p.Client.Do(ctx, "GET", reqURL)
		if err != nil {
			return nil, fmt.Errorf("Overpass API に接続できません: %w", err)
		}
		if resp.Status == 429 || resp.Status == 504 {
			return nil, fmt.Errorf("Overpass API が混雑しています（HTTP %d）。時間を置いて再実行してください", resp.Status)
		}
		if resp.Status >= 400 {
			body := strings.TrimSpace(string(resp.Body))
			if len(body) > 300 {
				body = body[:300]
			}
			return nil, fmt.Errorf("Overpass API が HTTP %d を返しました: %s", resp.Status, body)
		}
		cands, err := ParseOverpass(resp.Body)
		if err != nil {
			return nil, err
		}
		if len(cands) > 0 {
			return dedupe(cands, limit)
		}
		lastErr = fmt.Errorf("「%s」に一致するエリアが見つかりませんでした", cand)
	}
	if lastErr == nil {
		lastErr = errors.New("候補が見つかりませんでした")
	}
	return nil, lastErr
}

// ParseOverpass extracts website candidates from an Overpass JSON response.
func ParseOverpass(data []byte) ([]Candidate, error) {
	var resp overpassResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("Overpass の応答を解析できません: %w", err)
	}
	var out []Candidate
	for _, el := range resp.Elements {
		site := ""
		for _, k := range []string{"website", "contact:website", "url", "contact:url"} {
			if v := strings.TrimSpace(el.Tags[k]); v != "" {
				site = v
				break
			}
		}
		if site == "" {
			continue
		}
		if !strings.Contains(site, "://") {
			site = "https://" + site
		}
		name := strings.TrimSpace(el.Tags["name:ja"])
		if name == "" {
			name = strings.TrimSpace(el.Tags["name"])
		}
		out = append(out, Candidate{
			URL:       site,
			Name:      name,
			Source:    "osm",
			SourceRef: fmt.Sprintf("osm:%s/%d", el.Type, el.ID),
		})
	}
	return out, nil
}
