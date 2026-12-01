package web

import (
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tonbiattack/site-scout/internal/collect"
	"github.com/tonbiattack/site-scout/internal/store"
)

// pageSize is the number of sites per page.
const pageSize = 50

// decodeFilter reads the list filters from the query string.
func decodeFilter(v url.Values) store.Filter {
	f := store.Filter{
		Query:  strings.TrimSpace(v.Get("q")),
		Status: strings.TrimSpace(v.Get("status")),
		Source: strings.TrimSpace(v.Get("source")),
		Sort:   strings.TrimSpace(v.Get("sort")),
		Order:  strings.TrimSpace(v.Get("order")),
	}
	if n, err := strconv.Atoi(v.Get("min")); err == nil {
		f.MinScore = &n
	}
	if n, err := strconv.Atoi(v.Get("max")); err == nil {
		f.MaxScore = &n
	}
	page, _ := strconv.Atoi(v.Get("page"))
	if page < 1 {
		page = 1
	}
	f.Limit = pageSize
	f.Offset = (page - 1) * pageSize
	return f
}

// encodeFilter turns a filter back into query parameters so links and exports
// keep the current view.
func encodeFilter(f store.Filter) url.Values {
	v := url.Values{}
	if f.Query != "" {
		v.Set("q", f.Query)
	}
	if f.Status != "" {
		v.Set("status", f.Status)
	}
	if f.Source != "" {
		v.Set("source", f.Source)
	}
	if f.MinScore != nil {
		v.Set("min", strconv.Itoa(*f.MinScore))
	}
	if f.MaxScore != nil {
		v.Set("max", strconv.Itoa(*f.MaxScore))
	}
	if f.Sort != "" {
		v.Set("sort", f.Sort)
	}
	if f.Order != "" {
		v.Set("order", f.Order)
	}
	return v
}

// filterLabel describes a filter in one line for reports.
func filterLabel(f store.Filter) string {
	var parts []string
	if f.Query != "" {
		parts = append(parts, "検索="+f.Query)
	}
	if f.Status != "" {
		if f.Status == "none" {
			parts = append(parts, "状態=未診断")
		} else {
			parts = append(parts, "状態="+f.Status)
		}
	}
	if f.Source != "" {
		parts = append(parts, "取得元="+f.Source)
	}
	if f.MinScore != nil {
		parts = append(parts, "スコア>="+strconv.Itoa(*f.MinScore))
	}
	if f.MaxScore != nil {
		parts = append(parts, "スコア<="+strconv.Itoa(*f.MaxScore))
	}
	return strings.Join(parts, " / ")
}

func urlQueryEscape(s string) string { return url.QueryEscape(s) }

// pageURL keeps the current filters and changes only the page number.
func pageURL(q url.Values, page int) string {
	out := url.Values{}
	for k, v := range q {
		out[k] = append([]string(nil), v...)
	}
	out.Set("page", strconv.Itoa(page))
	return "/sites?" + out.Encode()
}

// previewCache keeps collect results between the preview and the import POST.
// It is in-memory and short lived: a restart simply requires re-running the
// collection, which is cheap and keeps the tool stateless.
type previewCache struct {
	mu    sync.Mutex
	items map[string]previewEntry
	ttl   time.Duration
}

type previewEntry struct {
	candidates []collect.Candidate
	created    time.Time
}

func newPreviewCache(ttl time.Duration) *previewCache {
	return &previewCache{items: map[string]previewEntry{}, ttl: ttl}
}

func (c *previewCache) put(cands []collect.Candidate) string {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		// Fall back to a time based key; collision risk is negligible here.
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	token := hex.EncodeToString(buf)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked()
	c.items[token] = previewEntry{candidates: cands, created: time.Now()}
	return token
}

func (c *previewCache) get(token string) ([]collect.Candidate, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked()
	e, ok := c.items[token]
	if !ok {
		return nil, false
	}
	return e.candidates, true
}

func (c *previewCache) pruneLocked() {
	cut := time.Now().Add(-c.ttl)
	for k, e := range c.items {
		if e.created.Before(cut) {
			delete(c.items, k)
		}
	}
}
