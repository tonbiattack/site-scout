// Package normalize turns user input and collected links into a single
// canonical URL form so that duplicates collapse into one site row.
package normalize

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"golang.org/x/net/idna"
)

// trackingParams are removed before deduplication. They never change which
// page is served and would otherwise create one site row per campaign click.
var trackingParams = map[string]bool{
	"utm_source":   true,
	"utm_medium":   true,
	"utm_campaign": true,
	"utm_term":     true,
	"utm_content":  true,
	"utm_id":       true,
	"fbclid":       true,
	"gclid":        true,
	"msclkid":      true,
	"yclid":        true,
	"igshid":       true,
	"mc_cid":       true,
	"mc_eid":       true,
	"_ga":          true,
}

// ErrEmpty is returned when the input contains no host.
var ErrEmpty = errors.New("URL にホスト名がありません")

// ErrScheme is returned for a scheme other than http/https.
var ErrScheme = errors.New("http または https の URL のみ対応しています")

// URL canonicalizes raw input. A missing scheme defaults to https.
func URL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ErrEmpty
	}
	// Tolerate pasted text such as "https://example.com/ (トップ)".
	if i := strings.IndexAny(s, " \t\r\n"); i >= 0 {
		s = s[:i]
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("URL を解釈できません: %w", err)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", ErrScheme
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return "", ErrEmpty
	}
	// Store internationalized names in their ASCII (punycode) form so that
	// the same site entered as 例え.jp and xn--... is one row.
	if ascii, err := idna.Lookup.ToASCII(host); err == nil {
		host = ascii
	}
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		u.Host = host + ":" + port
	} else {
		u.Host = host
	}
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""

	path := u.EscapedPath()
	path = strings.ReplaceAll(path, "//", "/")
	if path == "" {
		path = "/"
	}
	if len(path) > 1 {
		path = strings.TrimRight(path, "/")
	}
	if p, err := url.PathUnescape(path); err == nil {
		u.Path = p
		u.RawPath = ""
	}

	if q := u.Query(); len(q) > 0 {
		for k := range q {
			if trackingParams[strings.ToLower(k)] {
				q.Del(k)
			}
		}
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			vals := q[k]
			sort.Strings(vals)
			for _, v := range vals {
				parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(v))
			}
		}
		u.RawQuery = strings.Join(parts, "&")
	}

	return u.String(), nil
}

// Host returns the lower-cased hostname of a normalized URL.
func Host(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

// IsHTTP reports whether raw looks like an http(s) address. A scheme-less value
// such as "example.com" is accepted because providers and CSV files often omit
// the scheme; anything with a non-http scheme is rejected.
func IsHTTP(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "/") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	switch u.Scheme {
	case "http", "https":
		return u.Hostname() != ""
	case "":
		return !strings.ContainsAny(raw, " \t\r\n") && strings.Contains(raw, ".")
	default:
		return false
	}
}

// SameSite reports whether two hosts belong to the same registrable domain.
// It approximates the public suffix list: the last two labels, or the last
// three for the common Japanese two-level suffixes (co.jp, ne.jp, ...). The
// tool has no bundled PSL, and this value is only used to order link checks.
func SameSite(a, b string) bool {
	a = registrable(strings.ToLower(strings.TrimSuffix(a, ".")))
	b = registrable(strings.ToLower(strings.TrimSuffix(b, ".")))
	if a == "" || b == "" {
		return false
	}
	return a == b
}

var twoLevelSuffix = map[string]bool{
	"co": true, "ne": true, "or": true, "ac": true, "go": true,
	"ed": true, "gr": true, "lg": true, "ad": true,
}

func registrable(host string) string {
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	if twoLevelSuffix[labels[len(labels)-2]] {
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

// Resolve resolves href against base and normalizes it. Non-http links and
// fragments return an error so callers can skip them.
func Resolve(base, href string) (string, error) {
	href = strings.TrimSpace(href)
	if href == "" || strings.HasPrefix(href, "#") {
		return "", errors.New("empty or fragment link")
	}
	lower := strings.ToLower(href)
	for _, p := range []string{"javascript:", "mailto:", "tel:", "data:", "about:", "file:"} {
		if strings.HasPrefix(lower, p) {
			return "", fmt.Errorf("unsupported scheme: %s", p)
		}
	}
	bu, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	hu, err := url.Parse(href)
	if err != nil {
		return "", err
	}
	return URL(bu.ResolveReference(hu).String())
}
