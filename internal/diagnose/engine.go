// Package diagnose fetches one site and scores it with explicit, reproducible
// checks. Every finding stores the weight and the evidence used to decide it.
package diagnose

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tonbiattack/site-scout/internal/fetch"
	"github.com/tonbiattack/site-scout/internal/lighthouse"
	"github.com/tonbiattack/site-scout/internal/model"
	"github.com/tonbiattack/site-scout/internal/safehttp"
)

// LighthouseMode controls the optional Lighthouse stage.
type LighthouseMode string

const (
	// LighthouseOff never runs Lighthouse.
	LighthouseOff LighthouseMode = "off"
	// LighthouseAuto runs Lighthouse only when a local binary exists.
	LighthouseAuto LighthouseMode = "auto"
	// LighthouseOn requires Lighthouse; a missing binary is reported as skip.
	LighthouseOn LighthouseMode = "on"
)

// Options configures the engine.
type Options struct {
	MaxLinks        int
	LinkConcurrency int
	LinkTimeout     time.Duration
	LighthouseMode  LighthouseMode
}

// DefaultOptions returns conservative limits: 12 links, 3 in parallel, 8s each
// and Lighthouse when a local binary happens to exist.
func DefaultOptions() Options {
	return Options{
		MaxLinks:        12,
		LinkConcurrency: 3,
		LinkTimeout:     8 * time.Second,
		LighthouseMode:  LighthouseAuto,
	}
}

// Engine diagnoses sites. It is safe for concurrent use.
type Engine struct {
	Client     *safehttp.Client
	Options    Options
	Lighthouse *lighthouse.Runner
}

// New builds an Engine. lh may be nil to disable Lighthouse.
func New(client *safehttp.Client, opts Options, lh *lighthouse.Runner) *Engine {
	if opts.MaxLinks < 0 {
		opts.MaxLinks = 0
	}
	if opts.LinkConcurrency <= 0 {
		opts.LinkConcurrency = 3
	}
	if opts.LinkTimeout <= 0 {
		opts.LinkTimeout = 8 * time.Second
	}
	if opts.LighthouseMode == "" {
		opts.LighthouseMode = LighthouseAuto
	}
	return &Engine{Client: client, Options: opts, Lighthouse: lh}
}

// Run fetches site and returns a completed run record (not yet persisted).
func (e *Engine) Run(ctx context.Context, site model.Site) model.Run {
	run := model.Run{
		SiteID:    site.ID,
		StartedAt: time.Now().UTC(),
		Mode:      "http",
	}
	e.Client.Invalidate(site.URL)
	page, err := fetch.Fetch(ctx, e.Client, site.URL)
	if err != nil {
		return e.failRun(run, err)
	}
	return e.Analyze(ctx, site, page, run)
}

// failRun records a fetch-level failure. The distinction matters: an
// unreachable site has no score, so it is never shown as a bad site.
func (e *Engine) failRun(run model.Run, err error) model.Run {
	run.FinishedAt = time.Now().UTC()
	run.Error = err.Error()
	switch {
	case errors.Is(err, context.Canceled):
		run.Status = model.StatusCanceled
	case safehttp.Unreachable(err):
		run.Status = model.StatusUnreachable
	case safehttp.Blocked(err):
		run.Status = model.StatusError
		run.Error = "SSRF 対策にブロックされました: " + err.Error()
	default:
		run.Status = model.StatusError
	}
	msg := "ページを取得できませんでした"
	ev := err.Error()
	var e2 *safehttp.Error
	if errors.As(err, &e2) {
		switch e2.Kind {
		case safehttp.KindDNS:
			msg = "ドメイン名を解決できませんでした（DNS エラー）"
			ev = "ホスト名が存在しないか、DNS が応答していません: " + e2.Err.Error()
		case safehttp.KindTimeout:
			msg = "応答がタイムアウトしました"
		case safehttp.KindTLS:
			msg = "TLS 証明書の検証に失敗しました"
		case safehttp.KindNetwork:
			msg = "サーバーに接続できませんでした"
		case safehttp.KindBlocked:
			msg = "SSRF 対策により取得をブロックしました（ローカル/プライベート IP）"
			ev = "ローカル検証で必要なら -allow-private を指定してください"
		}
	}
	// A fetch failure is recorded as an error, not as a failed check: the page
	// was never assessed, so it must not read as "this site is bad".
	run.Findings = []model.Finding{mk(model.CategoryReachability, "reachability.fetch", "ページ取得",
		model.SeverityCritical, 0, model.FindingError, msg, ev)}
	return run
}

// Analyze scores an already fetched page. It is exported so tests can feed a
// hand-built page without any network access.
func (e *Engine) Analyze(ctx context.Context, site model.Site, page *fetch.Page, run model.Run) model.Run {
	if run.StartedAt.IsZero() {
		run.StartedAt = time.Now().UTC()
	}
	run.HTTPStatus = page.Status
	run.FinalURL = page.FinalURL
	run.ElapsedMS = page.Elapsed.Milliseconds()
	if page.TLS != nil && len(page.TLS.PeerCertificates) > 0 {
		t := page.TLS.PeerCertificates[0].NotAfter.UTC()
		run.TLSExpiresAt = &t
	}

	findings := checkReachability(page)
	findings = append(findings, checkSecurity(page)...)
	findings = append(findings, checkContent(page)...)
	findings = append(findings, checkAccessibility(page)...)

	totalLinks := 0
	if page.Doc != nil {
		totalLinks = len(page.Doc.Links)
	}
	if page.Status < 400 && page.Doc != nil && e.Options.MaxLinks > 0 {
		links := e.checkLinks(ctx, page)
		run.Links = links
		findings = append(findings, linkFindings(links, totalLinks)...)
	} else {
		findings = append(findings, linkFindings(nil, 0)...)
	}

	if page.Doc != nil && page.ParseError != "" {
		findings = append(findings, mk(model.CategoryContent, "content.parse", "HTML 解析",
			model.SeverityLow, 0, model.FindingError, "HTML の解析で問題がありました", page.ParseError))
	}

	findings = append(findings, e.lighthouseFindings(ctx, page)...)

	run.Findings = findings
	run.Status = model.StatusOK
	score, _ := ComputeScore(findings)
	run.Score = &score
	run.Grade = model.GradeFromScore(score)
	run.FinishedAt = time.Now().UTC()
	if ctx.Err() != nil {
		run.Status = model.StatusCanceled
		run.Error = ctx.Err().Error()
	}
	return run
}

func (e *Engine) lighthouseFindings(ctx context.Context, page *fetch.Page) []model.Finding {
	if e.Lighthouse == nil || e.Options.LighthouseMode == LighthouseOff {
		return nil
	}
	if page.Status != 200 || page.Doc == nil {
		return nil
	}
	if e.Options.LighthouseMode == LighthouseAuto && !e.Lighthouse.Available() {
		return []model.Finding{mk(model.CategoryPerformance, "perf.lighthouse", "Lighthouse",
			model.SeverityInfo, 0, model.FindingSkip,
			"Lighthouse が無いためパフォーマンス計測をスキップしました",
			"npm i -g lighthouse で導入するか -lighthouse=off で無効化できます")}
	}
	res, err := e.Lighthouse.Run(ctx, page.FinalURL)
	if err != nil {
		return []model.Finding{mk(model.CategoryPerformance, "perf.lighthouse", "Lighthouse",
			model.SeverityInfo, 0, model.FindingSkip,
			"Lighthouse を実行できませんでした", err.Error())}
	}
	var out []model.Finding
	add := func(cat model.Category, code, title string, weight int, v *int) {
		if v == nil {
			out = append(out, mk(cat, code, title, model.SeverityInfo, 0, model.FindingSkip, "Lighthouse がスコアを返しませんでした", ""))
			return
		}
		st := model.FindingFail
		switch {
		case *v >= 90:
			st = model.FindingPass
		case *v >= 50:
			st = model.FindingWarn
		}
		out = append(out, mk(cat, code, title, model.SeverityHigh, weight, st,
			fmt.Sprintf("Lighthouse スコア %d / 100", *v),
			fmt.Sprintf("lighthouse %s（モバイル既定）", res.Version)))
	}
	add(model.CategoryPerformance, "perf.lighthouse.performance", "Lighthouse パフォーマンス", 40, res.Performance)
	add(model.CategoryContent, "content.lighthouse.seo", "Lighthouse SEO", 20, res.SEO)
	add(model.CategoryAccessibility, "a11y.lighthouse", "Lighthouse アクセシビリティ", 20, res.Accessibility)
	add(model.CategorySecurity, "security.lighthouse.best_practices", "Lighthouse ベストプラクティス", 20, res.BestPractices)
	return out
}

// SummaryLine renders a one-line human summary of a run (used by CLI output).
func SummaryLine(site model.Site, run model.Run) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s ", site.URL)
	switch run.Status {
	case model.StatusOK:
		if run.Score != nil {
			fmt.Fprintf(&b, "score=%d grade=%s", *run.Score, run.Grade)
		}
		fails, warns := 0, 0
		for _, f := range run.Findings {
			switch f.Status {
			case model.FindingFail:
				fails++
			case model.FindingWarn:
				warns++
			}
		}
		fmt.Fprintf(&b, " fail=%d warn=%d http=%d %dms", fails, warns, run.HTTPStatus, run.ElapsedMS)
	case model.StatusUnreachable:
		fmt.Fprintf(&b, "取得失敗: %s", run.Error)
	default:
		fmt.Fprintf(&b, "%s: %s", run.Status, run.Error)
	}
	return b.String()
}
