package diagnose

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/tonbiattack/site-scout/internal/fetch"
	"github.com/tonbiattack/site-scout/internal/model"
	"github.com/tonbiattack/site-scout/internal/normalize"
	"github.com/tonbiattack/site-scout/internal/safehttp"
)

// linkCandidate is one internal or external link selected for probing.
type linkCandidate struct {
	URL   string
	SameSite bool
}

// collectLinks resolves, deduplicates and orders the links to probe.
func collectLinks(page *fetch.Page, limit int) []linkCandidate {
	if page.Doc == nil || limit <= 0 {
		return nil
	}
	base := page.FinalURL
	if base == "" {
		base = page.URL
	}
	seen := map[string]bool{base: true}
	if page.URL != "" {
		seen[page.URL] = true
	}
	var same, external []linkCandidate
	for _, l := range page.Doc.Links {
		u, err := normalize.Resolve(base, l.Href)
		if err != nil || seen[u] {
			continue
		}
		seen[u] = true
		host := normalize.Host(u)
		c := linkCandidate{URL: u, SameSite: normalize.SameSite(host, normalize.Host(base))}
		if c.SameSite {
			same = append(same, c)
		} else {
			external = append(external, c)
		}
	}
	out := append(same, external...)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// checkLinks probes up to Options.MaxLinks links with a small concurrency.
func (e *Engine) checkLinks(ctx context.Context, page *fetch.Page) []model.LinkCheck {
	cands := collectLinks(page, e.Options.MaxLinks)
	if len(cands) == 0 {
		return nil
	}
	results := make([]model.LinkCheck, len(cands))
	sem := make(chan struct{}, max(1, e.Options.LinkConcurrency))
	var wg sync.WaitGroup
	for i, c := range cands {
		wg.Add(1)
		go func(i int, c linkCandidate) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[i] = model.LinkCheck{URL: c.URL, Note: "キャンセル"}
				return
			}
			results[i] = e.probeLink(ctx, c.URL)
		}(i, c)
	}
	wg.Wait()
	return results
}

func (e *Engine) probeLink(ctx context.Context, u string) model.LinkCheck {
	cctx, cancel := context.WithTimeout(ctx, e.Options.LinkTimeout)
	defer cancel()
	res, err := e.Client.Head(cctx, u)
	note := ""
	if err == nil && (res.Status == http.StatusMethodNotAllowed || res.Status == http.StatusNotImplemented || res.Status == http.StatusForbidden) {
		res, err = e.Client.Get(cctx, u)
		note = "GET で再確認"
	}
	if err != nil {
		return model.LinkCheck{URL: u, Status: 0, OK: false, Note: linkErrorNote(err)}
	}
	switch {
	case res.Status < 400:
		return model.LinkCheck{URL: u, Status: res.Status, OK: true, Note: note}
	case res.Status == http.StatusForbidden, res.Status == http.StatusTooManyRequests:
		// A bot wall or rate limit is not proof that the link is broken.
		return model.LinkCheck{URL: u, Status: res.Status, OK: true, Note: "アクセス拒否（自動判定では破損とみなさない）"}
	default:
		return model.LinkCheck{URL: u, Status: res.Status, OK: false, Note: note}
	}
}

func linkErrorNote(err error) string {
	switch {
	case safehttp.Blocked(err):
		return "SSRF 対策により検査対象外"
	case safehttp.Unreachable(err):
		return "接続できません"
	}
	return err.Error()
}

// linkFindings summarizes link probe results into findings.
func linkFindings(checks []model.LinkCheck, scanned int) []model.Finding {
	var out []model.Finding
	if scanned == 0 {
		return []model.Finding{mk(model.CategoryLinks, "links.broken", "リンク切れ",
			model.SeverityHigh, 70, model.FindingSkip, "検査対象のリンクがありません", "")}
	}
	if len(checks) == 0 {
		out = append(out, mk(model.CategoryLinks, "links.broken", "リンク切れ",
			model.SeverityHigh, 70, model.FindingSkip, "リンク検査を実行していません", ""))
		return out
	}
	broken := 0
	for _, c := range checks {
		if !c.OK {
			broken++
		}
	}
	ratio := float64(broken) / float64(len(checks))
	var st model.FindingStatus
	var msg string
	switch {
	case broken == 0:
		st = model.FindingPass
		msg = fmt.Sprintf("検査した %d 本のリンクはすべて応答しました", len(checks))
	case ratio <= 0.1:
		st = model.FindingWarn
		msg = fmt.Sprintf("%d / %d 本のリンクが応答しません", broken, len(checks))
	default:
		st = model.FindingFail
		msg = fmt.Sprintf("%d / %d 本のリンクが応答しません", broken, len(checks))
	}
	var ev strings.Builder
	for _, c := range checks {
		if c.OK {
			continue
		}
		fmt.Fprintf(&ev, "HTTP %d %s\n", c.Status, c.URL)
	}
	out = append(out, mk(model.CategoryLinks, "links.broken", "リンク切れ",
		model.SeverityHigh, 70, st, msg, strings.TrimSpace(ev.String())))
	if scanned > len(checks) {
		out = append(out, mk(model.CategoryLinks, "links.sampled", "リンク検査の範囲",
			model.SeverityInfo, 0, model.FindingPass,
			fmt.Sprintf("リンク %d 本のうち %d 本を検査しました（上限による）", scanned, len(checks)),
			"上限は -max-links で変更できます"))
	}
	return out
}
