// Package store persists sites, runs, findings and link checks in SQLite.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/tonbiattack/site-scout/internal/model"
)

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

const timeLayout = time.RFC3339Nano

const schema = `
CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sites (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  url           TEXT NOT NULL UNIQUE,
  host          TEXT NOT NULL,
  name          TEXT NOT NULL DEFAULT '',
  source        TEXT NOT NULL DEFAULT 'manual',
  source_ref    TEXT NOT NULL DEFAULT '',
  first_seen_at TEXT NOT NULL,
  collected_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sites_host ON sites(host);
CREATE INDEX IF NOT EXISTS idx_sites_source ON sites(source);

CREATE TABLE IF NOT EXISTS runs (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id        INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  started_at     TEXT NOT NULL,
  finished_at    TEXT,
  status         TEXT NOT NULL,
  score          INTEGER,
  grade          TEXT NOT NULL DEFAULT '',
  http_status    INTEGER NOT NULL DEFAULT 0,
  final_url      TEXT NOT NULL DEFAULT '',
  elapsed_ms     INTEGER NOT NULL DEFAULT 0,
  tls_expires_at TEXT,
  mode           TEXT NOT NULL DEFAULT 'http',
  error          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_runs_site ON runs(site_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_runs_started ON runs(started_at DESC);

CREATE TABLE IF NOT EXISTS findings (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id   INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  category TEXT NOT NULL,
  code     TEXT NOT NULL,
  title    TEXT NOT NULL,
  status   TEXT NOT NULL,
  severity TEXT NOT NULL,
  weight   INTEGER NOT NULL DEFAULT 0,
  message  TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
CREATE INDEX IF NOT EXISTS idx_findings_code ON findings(code);

CREATE TABLE IF NOT EXISTS link_checks (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id  INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  url     TEXT NOT NULL,
  status  INTEGER NOT NULL DEFAULT 0,
  ok      INTEGER NOT NULL DEFAULT 0,
  note    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_links_run ON link_checks(run_id);
`

// Store is a SQLite-backed repository. It is safe for concurrent use.
type Store struct {
	db   *sql.DB
	path string
}

// Open opens (and migrates) the database at path. Use ":memory:" for tests.
func Open(path string) (*Store, error) {
	dsn := path
	if path == ":memory:" {
		dsn = "file::memory:?cache=shared"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("SQLite を開けません: %w", err)
	}
	if path == ":memory:" {
		db.SetMaxOpenConns(1)
	} else {
		db.SetMaxOpenConns(8)
	}
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, p := range []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA busy_timeout=5000",
		"PRAGMA foreign_keys=ON",
		"PRAGMA synchronous=NORMAL",
	} {
		if _, err := db.ExecContext(ctx, p); err != nil {
			// WAL is not supported for in-memory databases; that is fine.
			if !strings.Contains(strings.ToLower(p), "journal_mode") {
				_ = db.Close()
				return nil, fmt.Errorf("%s: %w", p, err)
			}
		}
	}
	if _, err := db.ExecContext(ctx, schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("スキーマの作成に失敗: %w", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO meta(key,value) VALUES('schema_version','1') ON CONFLICT(key) DO NOTHING`); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, path: path}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// DB exposes the underlying handle for tests and maintenance commands.
func (s *Store) DB() *sql.DB { return s.db }

// Path returns the file path the store was opened with.
func (s *Store) Path() string { return s.path }

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(timeLayout)
}

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(timeLayout, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

func parseTimePtr(s sql.NullString) *time.Time {
	if !s.Valid || s.String == "" {
		return nil
	}
	t := parseTime(s.String)
	if t.IsZero() {
		return nil
	}
	return &t
}

// UpsertSite inserts a site or returns the existing row for the same
// normalized URL. It reports whether a new row was created.
func (s *Store) UpsertSite(ctx context.Context, site model.Site) (model.Site, bool, error) {
	now := time.Now().UTC()
	if site.FirstSeenAt.IsZero() {
		site.FirstSeenAt = now
	}
	if site.CollectedAt.IsZero() {
		site.CollectedAt = now
	}
	if site.Source == "" {
		site.Source = "manual"
	}
	res, err := s.db.ExecContext(ctx, `
INSERT INTO sites(url, host, name, source, source_ref, first_seen_at, collected_at)
VALUES(?,?,?,?,?,?,?)
ON CONFLICT(url) DO NOTHING`,
		site.URL, site.Host, site.Name, site.Source, site.SourceRef,
		fmtTime(site.FirstSeenAt), fmtTime(site.CollectedAt))
	if err != nil {
		return model.Site{}, false, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		existing, err := s.SiteByURL(ctx, site.URL)
		if err != nil {
			return model.Site{}, false, err
		}
		return *existing, false, nil
	}
	id, err := res.LastInsertId()
	if err != nil {
		return model.Site{}, false, err
	}
	site.ID = id
	return site, true, nil
}

// SiteByURL looks up a site by its normalized URL.
func (s *Store) SiteByURL(ctx context.Context, u string) (*model.Site, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id,url,host,name,source,source_ref,first_seen_at,collected_at FROM sites WHERE url=?`, u)
	var site model.Site
	var first, collected string
	if err := row.Scan(&site.ID, &site.URL, &site.Host, &site.Name, &site.Source, &site.SourceRef, &first, &collected); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	site.FirstSeenAt = parseTime(first)
	site.CollectedAt = parseTime(collected)
	return &site, nil
}

// GetSite looks up a site by id.
func (s *Store) GetSite(ctx context.Context, id int64) (*model.Site, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id,url,host,name,source,source_ref,first_seen_at,collected_at FROM sites WHERE id=?`, id)
	var site model.Site
	var first, collected string
	if err := row.Scan(&site.ID, &site.URL, &site.Host, &site.Name, &site.Source, &site.SourceRef, &first, &collected); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	site.FirstSeenAt = parseTime(first)
	site.CollectedAt = parseTime(collected)
	return &site, nil
}

// CreateRun inserts a run and returns its id.
func (s *Store) CreateRun(ctx context.Context, run *model.Run) error {
	if run.StartedAt.IsZero() {
		run.StartedAt = time.Now().UTC()
	}
	var tlsExp any
	if run.TLSExpiresAt != nil {
		tlsExp = fmtTime(*run.TLSExpiresAt)
	}
	res, err := s.db.ExecContext(ctx, `
INSERT INTO runs(site_id, started_at, finished_at, status, score, grade, http_status, final_url, elapsed_ms, tls_expires_at, mode, error)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		run.SiteID, fmtTime(run.StartedAt), nil, string(run.Status), run.Score, run.Grade,
		run.HTTPStatus, run.FinalURL, run.ElapsedMS, tlsExp, run.Mode, run.Error)
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	run.ID = id
	return nil
}

// FinishRun stores the outcome of a run together with its findings and link
// checks in one transaction.
func (s *Store) FinishRun(ctx context.Context, run *model.Run) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if run.FinishedAt.IsZero() {
		run.FinishedAt = time.Now().UTC()
	}
	var tlsExp any
	if run.TLSExpiresAt != nil {
		tlsExp = fmtTime(*run.TLSExpiresAt)
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE runs SET finished_at=?, status=?, score=?, grade=?, http_status=?, final_url=?, elapsed_ms=?, tls_expires_at=?, mode=?, error=? WHERE id=?`,
		fmtTime(run.FinishedAt), string(run.Status), run.Score, run.Grade, run.HTTPStatus,
		run.FinalURL, run.ElapsedMS, tlsExp, run.Mode, run.Error, run.ID); err != nil {
		return err
	}
	for _, f := range run.Findings {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO findings(run_id, category, code, title, status, severity, weight, message, evidence)
VALUES(?,?,?,?,?,?,?,?,?)`,
			run.ID, string(f.Category), f.Code, f.Title, string(f.Status), string(f.Severity),
			f.Weight, f.Message, f.Evidence); err != nil {
			return err
		}
	}
	for _, l := range run.Links {
		ok := 0
		if l.OK {
			ok = 1
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO link_checks(run_id, url, status, ok, note) VALUES(?,?,?,?,?)`,
			run.ID, l.URL, l.Status, ok, l.Note); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteRun removes a run (used when a run was canceled before any result).
func (s *Store) DeleteRun(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM runs WHERE id=?`, id)
	return err
}

// GetRun loads a run with its findings and link checks.
func (s *Store) GetRun(ctx context.Context, id int64) (*model.Run, error) {
	row := s.db.QueryRowContext(ctx, `
SELECT id, site_id, started_at, finished_at, status, score, grade, http_status, final_url, elapsed_ms, tls_expires_at, mode, error
FROM runs WHERE id=?`, id)
	var r model.Run
	var started, finished, status, grade, finalURL, mode, errText string
	var score sql.NullInt64
	var tlsExp sql.NullString
	if err := row.Scan(&r.ID, &r.SiteID, &started, &finished, &status, &score, &grade,
		&r.HTTPStatus, &finalURL, &r.ElapsedMS, &tlsExp, &mode, &errText); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	r.StartedAt = parseTime(started)
	r.FinishedAt = parseTime(finished)
	r.Status = model.RunStatus(status)
	if score.Valid {
		v := int(score.Int64)
		r.Score = &v
	}
	r.Grade = grade
	r.FinalURL = finalURL
	r.TLSExpiresAt = parseTimePtr(tlsExp)
	r.Mode = mode
	r.Error = errText
	findings, err := s.findings(ctx, r.ID)
	if err != nil {
		return nil, err
	}
	r.Findings = findings
	links, err := s.links(ctx, r.ID)
	if err != nil {
		return nil, err
	}
	r.Links = links
	return &r, nil
}

func (s *Store) findings(ctx context.Context, runID int64) ([]model.Finding, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, run_id, category, code, title, status, severity, weight, message, evidence
FROM findings WHERE run_id=? ORDER BY category, weight DESC, code`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Finding
	for rows.Next() {
		var f model.Finding
		var cat, st, sev string
		if err := rows.Scan(&f.ID, &f.RunID, &cat, &f.Code, &f.Title, &st, &sev, &f.Weight, &f.Message, &f.Evidence); err != nil {
			return nil, err
		}
		f.Category = model.Category(cat)
		f.Status = model.FindingStatus(st)
		f.Severity = model.Severity(sev)
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) links(ctx context.Context, runID int64) ([]model.LinkCheck, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, run_id, url, status, ok, note FROM link_checks WHERE run_id=? ORDER BY id`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.LinkCheck
	for rows.Next() {
		var l model.LinkCheck
		var ok int
		if err := rows.Scan(&l.ID, &l.RunID, &l.URL, &l.Status, &ok, &l.Note); err != nil {
			return nil, err
		}
		l.OK = ok != 0
		out = append(out, l)
	}
	return out, rows.Err()
}

// LatestRun returns the newest run for a site, or ErrNotFound.
func (s *Store) LatestRun(ctx context.Context, siteID int64) (*model.Run, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT id FROM runs WHERE site_id=? ORDER BY started_at DESC, id DESC LIMIT 1`, siteID).Scan(&id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return s.GetRun(ctx, id)
}

// ListRuns returns the runs of a site, newest first.
func (s *Store) ListRuns(ctx context.Context, siteID int64, limit int) ([]model.Run, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, site_id, started_at, finished_at, status, score, grade, http_status, final_url, elapsed_ms, tls_expires_at, mode, error
FROM runs WHERE site_id=? ORDER BY started_at DESC, id DESC LIMIT ?`, siteID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Run
	for rows.Next() {
		var r model.Run
		var started, finished, status, grade, finalURL, mode, errText string
		var score sql.NullInt64
		var tlsExp sql.NullString
		if err := rows.Scan(&r.ID, &r.SiteID, &started, &finished, &status, &score, &grade,
			&r.HTTPStatus, &finalURL, &r.ElapsedMS, &tlsExp, &mode, &errText); err != nil {
			return nil, err
		}
		r.StartedAt = parseTime(started)
		r.FinishedAt = parseTime(finished)
		r.Status = model.RunStatus(status)
		if score.Valid {
			v := int(score.Int64)
			r.Score = &v
		}
		r.Grade = grade
		r.FinalURL = finalURL
		r.TLSExpiresAt = parseTimePtr(tlsExp)
		r.Mode = mode
		r.Error = errText
		out = append(out, r)
	}
	return out, rows.Err()
}

// Filter selects sites for the list screen and for exports.
type Filter struct {
	Query    string
	Status   string // "", "none", or a model.RunStatus
	Source   string
	MinScore *int
	MaxScore *int
	Sort     string // recent | score | host | url | runs
	Order    string // asc | desc
	Limit    int
	Offset   int
}

func (f Filter) where() (string, []any) {
	var conds []string
	var args []any
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + strings.ToLower(q) + "%"
		conds = append(conds, "(lower(s.url) LIKE ? OR lower(s.host) LIKE ? OR lower(s.name) LIKE ?)")
		args = append(args, like, like, like)
	}
	if f.Source != "" {
		conds = append(conds, "s.source = ?")
		args = append(args, f.Source)
	}
	switch f.Status {
	case "":
	case "none":
		conds = append(conds, "r.id IS NULL")
	case "unreachable", "ok", "error", "canceled":
		conds = append(conds, "r.status = ?")
		args = append(args, f.Status)
	}
	if f.MinScore != nil {
		conds = append(conds, "r.score IS NOT NULL AND r.score >= ?")
		args = append(args, *f.MinScore)
	}
	if f.MaxScore != nil {
		conds = append(conds, "r.score IS NOT NULL AND r.score <= ?")
		args = append(args, *f.MaxScore)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

const latestRunJoin = `
FROM sites s
LEFT JOIN runs r ON r.id = (
  SELECT r2.id FROM runs r2 WHERE r2.site_id = s.id ORDER BY r2.started_at DESC, r2.id DESC LIMIT 1
)`

func (f Filter) orderBy() string {
	dir := "DESC"
	if strings.EqualFold(f.Order, "asc") {
		dir = "ASC"
	}
	switch f.Sort {
	case "score":
		return fmt.Sprintf(" ORDER BY (r.score IS NULL), r.score %s, s.host ASC", dir)
	case "host":
		return fmt.Sprintf(" ORDER BY s.host %s, s.url ASC", dir)
	case "url":
		return fmt.Sprintf(" ORDER BY s.url %s", dir)
	case "runs":
		return fmt.Sprintf(" ORDER BY (SELECT COUNT(*) FROM runs r3 WHERE r3.site_id=s.id) %s", dir)
	default:
		return fmt.Sprintf(" ORDER BY COALESCE(r.started_at, s.collected_at) %s, s.id DESC", dir)
	}
}

// ListSites returns a page of sites with their latest run.
func (s *Store) ListSites(ctx context.Context, f Filter) ([]model.SiteSummary, int, error) {
	where, args := f.where()
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*)`+latestRunJoin+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	q := `SELECT s.id, s.url, s.host, s.name, s.source, s.source_ref, s.first_seen_at, s.collected_at,
       r.id, r.started_at, r.finished_at, r.status, r.score, r.grade, r.http_status, r.elapsed_ms, r.error` +
		latestRunJoin + where + f.orderBy() + " LIMIT ? OFFSET ?"
	rows, err := s.db.QueryContext(ctx, q, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []model.SiteSummary
	for rows.Next() {
		var sum model.SiteSummary
		var first, collected string
		var runID sql.NullInt64
		var started, finished, status, grade, errText sql.NullString
		var score sql.NullInt64
		var httpStatus sql.NullInt64
		var elapsed sql.NullInt64
		if err := rows.Scan(&sum.ID, &sum.URL, &sum.Host, &sum.Name, &sum.Source, &sum.SourceRef,
			&first, &collected, &runID, &started, &finished, &status, &score, &grade,
			&httpStatus, &elapsed, &errText); err != nil {
			return nil, 0, err
		}
		sum.FirstSeenAt = parseTime(first)
		sum.CollectedAt = parseTime(collected)
		if runID.Valid {
			r := &model.Run{
				ID:         runID.Int64,
				SiteID:     sum.ID,
				StartedAt:  parseTime(started.String),
				FinishedAt: parseTime(finished.String),
				Status:     model.RunStatus(status.String),
				Grade:      grade.String,
				HTTPStatus: int(httpStatus.Int64),
				ElapsedMS:  elapsed.Int64,
				Error:      errText.String,
			}
			if score.Valid {
				v := int(score.Int64)
				r.Score = &v
			}
			sum.Run = r
		}
		out = append(out, sum)
	}
	return out, total, rows.Err()
}

// SitesByIDs loads sites for the given ids, preserving no particular order.
func (s *Store) SitesByIDs(ctx context.Context, ids []int64) ([]model.Site, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,url,host,name,source,source_ref,first_seen_at,collected_at FROM sites WHERE id IN (`+strings.Join(placeholders, ",")+`) ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Site
	for rows.Next() {
		var site model.Site
		var first, collected string
		if err := rows.Scan(&site.ID, &site.URL, &site.Host, &site.Name, &site.Source, &site.SourceRef, &first, &collected); err != nil {
			return nil, err
		}
		site.FirstSeenAt = parseTime(first)
		site.CollectedAt = parseTime(collected)
		out = append(out, site)
	}
	return out, rows.Err()
}

// AllSites returns every site, ordered by id (used by diagnose -all and exports).
func (s *Store) AllSites(ctx context.Context) ([]model.Site, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,url,host,name,source,source_ref,first_seen_at,collected_at FROM sites ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Site
	for rows.Next() {
		var site model.Site
		var first, collected string
		if err := rows.Scan(&site.ID, &site.URL, &site.Host, &site.Name, &site.Source, &site.SourceRef, &first, &collected); err != nil {
			return nil, err
		}
		site.FirstSeenAt = parseTime(first)
		site.CollectedAt = parseTime(collected)
		out = append(out, site)
	}
	return out, rows.Err()
}

// DeleteSites removes sites and their runs.
func (s *Store) DeleteSites(ctx context.Context, ids []int64) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM sites WHERE id IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Stats summarizes the stored data for the dashboard.
type Stats struct {
	TotalSites   int
	Diagnosed    int
	Unreachable  int
	NeverRun     int
	AvgScore     float64
	GradeCounts  map[string]int
	StatusCounts map[string]int
	TotalRuns    int
	TopIssues    []IssueCount
	RecentRuns   []RecentRun
	Sources      []SourceCount
}

// IssueCount is a failing check aggregated across the latest runs.
type IssueCount struct {
	Code     string
	Title    string
	Category model.Category
	Count    int
	Severity model.Severity
}

// RecentRun is one row of the dashboard activity list.
type RecentRun struct {
	RunID   int64
	SiteID  int64
	URL     string
	Host    string
	Started time.Time
	Status  model.RunStatus
	Score   *int
	Grade   string
}

// SourceCount is a collected-site count per provider.
type SourceCount struct {
	Source string
	Count  int
}

// GetStats computes dashboard aggregates.
func (s *Store) GetStats(ctx context.Context) (*Stats, error) {
	st := &Stats{GradeCounts: map[string]int{}, StatusCounts: map[string]int{}}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sites`).Scan(&st.TotalSites); err != nil {
		return nil, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs`).Scan(&st.TotalRuns); err != nil {
		return nil, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sites s WHERE NOT EXISTS (SELECT 1 FROM runs r WHERE r.site_id=s.id)`).Scan(&st.NeverRun); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT r.status, COUNT(*), COALESCE(AVG(r.score),0), r.grade
FROM runs r
WHERE r.id IN (SELECT r2.id FROM runs r2 WHERE r2.site_id=r.site_id ORDER BY r2.started_at DESC, r2.id DESC LIMIT 1)
GROUP BY r.status, r.grade`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var scoreSum float64
	var scored int
	for rows.Next() {
		var status, grade string
		var n int
		var avg float64
		if err := rows.Scan(&status, &n, &avg, &grade); err != nil {
			return nil, err
		}
		st.StatusCounts[status] += n
		switch model.RunStatus(status) {
		case model.StatusOK:
			st.Diagnosed += n
			scoreSum += avg * float64(n)
			scored += n
			if grade != "" {
				st.GradeCounts[grade] += n
			}
		case model.StatusUnreachable:
			st.Unreachable += n
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if scored > 0 {
		st.AvgScore = scoreSum / float64(scored)
	}

	issueRows, err := s.db.QueryContext(ctx, `
SELECT f.code, f.title, f.category, f.severity, COUNT(*)
FROM findings f
WHERE f.status IN ('fail','warn')
  AND f.run_id IN (
    SELECT r2.id FROM runs r2
    WHERE r2.id = (SELECT r3.id FROM runs r3 WHERE r3.site_id=r2.site_id ORDER BY r3.started_at DESC, r3.id DESC LIMIT 1)
  )
GROUP BY f.code
ORDER BY COUNT(*) DESC, f.code
LIMIT 12`)
	if err != nil {
		return nil, err
	}
	defer issueRows.Close()
	for issueRows.Next() {
		var ic IssueCount
		var cat, sev string
		if err := issueRows.Scan(&ic.Code, &ic.Title, &cat, &sev, &ic.Count); err != nil {
			return nil, err
		}
		ic.Category = model.Category(cat)
		ic.Severity = model.Severity(sev)
		st.TopIssues = append(st.TopIssues, ic)
	}

	recentRows, err := s.db.QueryContext(ctx, `
SELECT r.id, r.site_id, s.url, s.host, r.started_at, r.status, r.score, r.grade
FROM runs r JOIN sites s ON s.id=r.site_id
ORDER BY r.started_at DESC, r.id DESC LIMIT 10`)
	if err != nil {
		return nil, err
	}
	defer recentRows.Close()
	for recentRows.Next() {
		var rr RecentRun
		var started, status, grade string
		var score sql.NullInt64
		if err := recentRows.Scan(&rr.RunID, &rr.SiteID, &rr.URL, &rr.Host, &started, &status, &score, &grade); err != nil {
			return nil, err
		}
		rr.Started = parseTime(started)
		rr.Status = model.RunStatus(status)
		rr.Grade = grade
		if score.Valid {
			v := int(score.Int64)
			rr.Score = &v
		}
		st.RecentRuns = append(st.RecentRuns, rr)
	}

	sourceRows, err := s.db.QueryContext(ctx, `SELECT source, COUNT(*) FROM sites GROUP BY source ORDER BY COUNT(*) DESC`)
	if err != nil {
		return nil, err
	}
	defer sourceRows.Close()
	for sourceRows.Next() {
		var sc SourceCount
		if err := sourceRows.Scan(&sc.Source, &sc.Count); err != nil {
			return nil, err
		}
		st.Sources = append(st.Sources, sc)
	}
	return st, nil
}

// ExportRow is one flat row per site for CSV/JSON/Markdown export.
type ExportRow struct {
	Site      model.Site
	Run       *model.Run
	Findings  []model.Finding
	FailCount int
	WarnCount int
}

// ExportRows returns every site matching f with its latest run and findings.
func (s *Store) ExportRows(ctx context.Context, f Filter) ([]ExportRow, error) {
	sums, _, err := s.ListSites(ctx, Filter{
		Query: f.Query, Status: f.Status, Source: f.Source,
		MinScore: f.MinScore, MaxScore: f.MaxScore,
		Sort: f.Sort, Order: f.Order, Limit: 100000, Offset: 0,
	})
	if err != nil {
		return nil, err
	}
	out := make([]ExportRow, 0, len(sums))
	for _, sum := range sums {
		row := ExportRow{Site: sum.Site}
		if sum.Run != nil {
			run, err := s.GetRun(ctx, sum.Run.ID)
			if err != nil {
				return nil, err
			}
			row.Run = run
			for _, fd := range run.Findings {
				switch fd.Status {
				case model.FindingFail:
					row.FailCount++
				case model.FindingWarn:
					row.WarnCount++
				}
			}
			row.Findings = run.Findings
		}
		out = append(out, row)
	}
	return out, nil
}

// SchemaVersion reports the stored schema version.
func (s *Store) SchemaVersion(ctx context.Context) (string, error) {
	var v string
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key='schema_version'`).Scan(&v); err != nil {
		return "", err
	}
	return v, nil
}
