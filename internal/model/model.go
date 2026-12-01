// Package model defines the domain types shared by the collector, the
// diagnosis engine, the store and the web UI.
package model

import "time"

// Category groups findings so that a score can be explained per aspect.
type Category string

const (
	CategoryReachability Category = "reachability"
	CategorySecurity     Category = "security"
	CategoryContent      Category = "content"
	CategoryPerformance  Category = "performance"
	CategoryAccessibility Category = "accessibility"
	CategoryLinks        Category = "links"
)

// CategoryOrder is the display order used by the UI and exports.
var CategoryOrder = []Category{
	CategoryReachability,
	CategorySecurity,
	CategoryContent,
	CategoryPerformance,
	CategoryAccessibility,
	CategoryLinks,
}

// CategoryWeight is the share of the total score contributed by a category.
// The weights are intentionally explicit: the score must be reproducible from
// the stored findings without guessing. See README "スコアの算出根拠".
var CategoryWeight = map[Category]int{
	CategoryReachability: 30,
	CategorySecurity:     15,
	CategoryContent:      25,
	CategoryPerformance:  15,
	CategoryAccessibility: 10,
	CategoryLinks:         5,
}

// CategoryLabel is the Japanese label shown in the UI.
var CategoryLabel = map[Category]string{
	CategoryReachability:  "到達性",
	CategorySecurity:      "セキュリティ",
	CategoryContent:       "コンテンツ/SEO",
	CategoryPerformance:   "パフォーマンス",
	CategoryAccessibility: "アクセシビリティ",
	CategoryLinks:         "リンク",
}

// RunStatus separates "we could not reach the site" from "the site was
// diagnosed and scored poorly". A fetch failure must never be reported as a
// quality failure.
type RunStatus string

const (
	// StatusOK means an HTTP response was obtained and the run was scored.
	StatusOK RunStatus = "ok"
	// StatusUnreachable means the request never produced a usable response
	// (DNS, TCP, TLS or timeout failure). Score is nil.
	StatusUnreachable RunStatus = "unreachable"
	// StatusError means the diagnosis itself failed (parser bug, IO error).
	StatusError RunStatus = "error"
	// StatusCanceled means the operator canceled the run.
	StatusCanceled RunStatus = "canceled"
)

// Valid reports whether s is a known run status.
func (s RunStatus) Valid() bool {
	switch s {
	case StatusOK, StatusUnreachable, StatusError, StatusCanceled:
		return true
	}
	return false
}

// Label is the Japanese label shown in the UI.
func (s RunStatus) Label() string {
	switch s {
	case StatusOK:
		return "診断済み"
	case StatusUnreachable:
		return "取得失敗"
	case StatusError:
		return "エラー"
	case StatusCanceled:
		return "キャンセル"
	}
	return string(s)
}

// FindingStatus is the outcome of a single check.
type FindingStatus string

const (
	// StatusPass means the check met the requirement.
	FindingPass FindingStatus = "pass"
	// FindingWarn means the check is usable but not ideal.
	FindingWarn FindingStatus = "warn"
	// FindingFail means the check violated the requirement.
	FindingFail FindingStatus = "fail"
	// FindingSkip means the check could not run (missing tool, not applicable).
	FindingSkip FindingStatus = "skip"
	// FindingError means the check itself raised an error.
	FindingError FindingStatus = "error"
)

// Label is the Japanese label shown in the UI.
func (s FindingStatus) Label() string {
	switch s {
	case FindingPass:
		return "合格"
	case FindingWarn:
		return "要改善"
	case FindingFail:
		return "不合格"
	case FindingSkip:
		return "スキップ"
	case FindingError:
		return "エラー"
	}
	return string(s)
}

// Severity expresses how much a failed check matters to a site owner.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Label is the Japanese label shown in the UI.
func (s Severity) Label() string {
	switch s {
	case SeverityCritical:
		return "致命的"
	case SeverityHigh:
		return "重大"
	case SeverityMedium:
		return "中"
	case SeverityLow:
		return "低"
	case SeverityInfo:
		return "情報"
	}
	return string(s)
}

// SeverityRank orders severities from most to least urgent (critical = 0).
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 0
	case SeverityHigh:
		return 1
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 3
	case SeverityInfo:
		return 4
	}
	return 5
}

// Finding is one check result with the evidence needed to reproduce it.
type Finding struct {
	ID       int64         `json:"id"`
	RunID    int64         `json:"run_id"`
	Category Category      `json:"category"`
	Code     string        `json:"code"`
	Title    string        `json:"title"`
	Status   FindingStatus `json:"status"`
	Severity Severity      `json:"severity"`
	Weight   int           `json:"weight"`
	Message  string        `json:"message"`
	Evidence string        `json:"evidence,omitempty"`
}

// LinkCheck records one link probed during a run.
type LinkCheck struct {
	ID     int64  `json:"id"`
	RunID  int64  `json:"run_id"`
	URL    string `json:"url"`
	Status int    `json:"status"`
	OK     bool   `json:"ok"`
	Note   string `json:"note,omitempty"`
}

// Site is a collected candidate website, unique by normalized URL.
type Site struct {
	ID          int64     `json:"id"`
	URL         string    `json:"url"`
	Host        string    `json:"host"`
	Source      string    `json:"source"`
	SourceRef   string    `json:"source_ref,omitempty"`
	Name        string    `json:"name,omitempty"`
	CollectedAt time.Time `json:"collected_at"`
	FirstSeenAt time.Time `json:"first_seen_at"`
}

// Run is one diagnosis of one site.
type Run struct {
	ID           int64      `json:"id"`
	SiteID       int64      `json:"site_id"`
	StartedAt    time.Time  `json:"started_at"`
	FinishedAt   time.Time  `json:"finished_at"`
	Status       RunStatus  `json:"status"`
	Score        *int       `json:"score,omitempty"`
	Grade        string     `json:"grade,omitempty"`
	HTTPStatus   int        `json:"http_status,omitempty"`
	FinalURL     string     `json:"final_url,omitempty"`
	ElapsedMS    int64      `json:"elapsed_ms,omitempty"`
	TLSExpiresAt *time.Time `json:"tls_expires_at,omitempty"`
	Mode         string     `json:"mode,omitempty"`
	Error        string     `json:"error,omitempty"`
	Findings     []Finding  `json:"findings,omitempty"`
	Links        []LinkCheck `json:"links,omitempty"`
}

// Duration returns the measured wall-clock time of the run.
func (r Run) Duration() time.Duration {
	if r.FinishedAt.IsZero() || r.StartedAt.IsZero() {
		return 0
	}
	return r.FinishedAt.Sub(r.StartedAt)
}

// GradeFromScore maps a 0-100 score to a letter grade. The thresholds are
// fixed constants so that a stored grade can always be re-derived.
func GradeFromScore(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}

// SiteSummary is a site joined with its latest run, used by list screens.
type SiteSummary struct {
	Site
	Run *Run
}
