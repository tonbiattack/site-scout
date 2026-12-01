package web

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/tonbiattack/site-scout/internal/diagnose"
	"github.com/tonbiattack/site-scout/internal/model"
	"github.com/tonbiattack/site-scout/internal/store"
)

// JobStatus is the lifecycle state of a diagnosis job.
type JobStatus string

// Job states.
const (
	JobQueued   JobStatus = "queued"
	JobRunning  JobStatus = "running"
	JobDone     JobStatus = "done"
	JobCanceled JobStatus = "canceled"
	JobFailed   JobStatus = "failed"
)

// Label is the Japanese label shown in the UI.
func (s JobStatus) Label() string {
	switch s {
	case JobQueued:
		return "待機中"
	case JobRunning:
		return "診断中"
	case JobDone:
		return "完了"
	case JobCanceled:
		return "キャンセル"
	case JobFailed:
		return "失敗"
	}
	return string(s)
}

// Active reports whether the job still holds a worker.
func (s JobStatus) Active() bool { return s == JobQueued || s == JobRunning }

// Job is one queued or finished diagnosis.
type Job struct {
	ID       int64
	SiteID   int64
	URL      string
	Host     string
	Status   JobStatus
	RunID    int64
	Score    *int
	Grade    string
	RunState model.RunStatus
	Error    string
	Started  time.Time
	Ended    time.Time

	mu     sync.Mutex
	cancel context.CancelFunc
}

// JobView is an immutable snapshot for templates.
type JobView struct {
	ID          int64
	SiteID      int64
	URL         string
	Host        string
	Status      JobStatus
	StatusLabel string
	RunID       int64
	Score       *int
	Grade       string
	Error       string
	Started     time.Time
	Elapsed     time.Duration
	Active      bool
}

// Manager runs diagnosis jobs with a bounded number of workers and keeps the
// cancel handles so the operator can stop a run from the UI.
type Manager struct {
	store     *store.Store
	engine    *diagnose.Engine
	sem       chan struct{}
	wg        sync.WaitGroup
	mu        sync.Mutex
	jobs      map[int64]*Job
	order     []int64
	nextID    int64
	keepLimit int
}

// NewManager bounds concurrency to workers (minimum 1).
func NewManager(st *store.Store, e *diagnose.Engine, workers int) *Manager {
	if workers < 1 {
		workers = 1
	}
	return &Manager{
		store:     st,
		engine:    e,
		sem:       make(chan struct{}, workers),
		jobs:      map[int64]*Job{},
		keepLimit: 300,
	}
}

// Workers reports the configured concurrency.
func (m *Manager) Workers() int { return cap(m.sem) }

// Enqueue registers a job per site and starts it in the background. The
// returned jobs are already visible to Snapshot.
// Enqueue starts one job per site. base may be a request context: it is
// detached first, because net/http cancels request contexts as soon as the
// handler returns and that must not abort background diagnosis.
func (m *Manager) Enqueue(base context.Context, sites []model.Site) []*Job {
	if base == nil {
		base = context.Background()
	}
	base = context.WithoutCancel(base)
	out := make([]*Job, 0, len(sites))
	for _, site := range sites {
		m.mu.Lock()
		m.nextID++
		j := &Job{
			ID:      m.nextID,
			SiteID:  site.ID,
			URL:     site.URL,
			Host:    site.Host,
			Status:  JobQueued,
			Started: time.Now(),
		}
		m.jobs[j.ID] = j
		m.order = append(m.order, j.ID)
		m.trimLocked()
		m.mu.Unlock()

		m.wg.Add(1)
		go m.work(base, j, site)
		out = append(out, j)
	}
	return out
}

func (m *Manager) trimLocked() {
	if len(m.order) <= m.keepLimit {
		return
	}
	drop := len(m.order) - m.keepLimit
	kept := m.order[:0]
	for i, id := range m.order {
		if i < drop {
			if j, ok := m.jobs[id]; ok && !j.Status.Active() {
				delete(m.jobs, id)
				continue
			}
		}
		kept = append(kept, id)
	}
	m.order = kept
}

func (m *Manager) work(base context.Context, j *Job, site model.Site) {
	defer m.wg.Done()

	select {
	case m.sem <- struct{}{}:
	case <-base.Done():
		m.finish(j, JobCanceled, "サーバー停止のため中断しました", nil)
		return
	}
	defer func() { <-m.sem }()

	ctx, cancel := context.WithCancel(base)
	j.mu.Lock()
	if j.Status == JobCanceled {
		// The operator canceled the job while it was still queued.
		j.mu.Unlock()
		cancel()
		return
	}
	j.cancel = cancel
	j.Status = JobRunning
	j.mu.Unlock()
	defer cancel()

	run := m.engine.Run(ctx, site)
	if err := m.store.CreateRun(ctx, &run); err != nil {
		// Persisting the run header failed; report the error but still show the
		// job outcome so the operator sees that something went wrong.
		m.finish(j, JobFailed, "結果を保存できませんでした: "+err.Error(), &run)
		return
	}
	if err := m.store.FinishRun(ctx, &run); err != nil {
		m.finish(j, JobFailed, "結果を保存できませんでした: "+err.Error(), &run)
		return
	}

	status := JobDone
	msg := run.Error
	switch run.Status {
	case model.StatusCanceled:
		status = JobCanceled
		if msg == "" {
			msg = "キャンセルしました"
		}
	case model.StatusError:
		status = JobFailed
	}
	j.mu.Lock()
	j.RunID = run.ID
	j.Score = run.Score
	j.Grade = run.Grade
	j.RunState = run.Status
	j.mu.Unlock()
	m.finish(j, status, msg, &run)
}

func (m *Manager) finish(j *Job, status JobStatus, msg string, run *model.Run) {
	j.mu.Lock()
	j.Status = status
	j.Error = msg
	j.Ended = time.Now()
	if run != nil {
		if run.ID != 0 {
			j.RunID = run.ID
		}
		j.Score = run.Score
		j.Grade = run.Grade
		j.RunState = run.Status
	}
	j.mu.Unlock()
}

// Cancel stops one job. It returns true when the job was still active.
func (m *Manager) Cancel(id int64) bool {
	m.mu.Lock()
	j, ok := m.jobs[id]
	m.mu.Unlock()
	if !ok {
		return false
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.Status.Active() {
		return false
	}
	if j.cancel != nil {
		j.cancel()
		return true
	}
	// Still queued: mark it canceled so the worker skips it when it starts.
	j.Status = JobCanceled
	j.Error = "キャンセルしました"
	j.Ended = time.Now()
	return true
}

// CancelAll stops every active job.
func (m *Manager) CancelAll() int {
	m.mu.Lock()
	ids := make([]int64, 0, len(m.jobs))
	for id := range m.jobs {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	n := 0
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		if m.Cancel(id) {
			n++
		}
	}
	return n
}

// Wait blocks until every started job has returned.
func (m *Manager) Wait() { m.wg.Wait() }

// Active reports how many jobs are queued or running.
func (m *Manager) Active() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, j := range m.jobs {
		j.mu.Lock()
		if j.Status.Active() {
			n++
		}
		j.mu.Unlock()
	}
	return n
}

// Snapshot returns jobs newest first, limited to limit entries (0 = all).
func (m *Manager) Snapshot(limit int) []JobView {
	m.mu.Lock()
	ids := make([]int64, len(m.order))
	copy(ids, m.order)
	m.mu.Unlock()

	views := make([]JobView, 0, len(ids))
	for i := len(ids) - 1; i >= 0; i-- {
		m.mu.Lock()
		j, ok := m.jobs[ids[i]]
		m.mu.Unlock()
		if !ok {
			continue
		}
		j.mu.Lock()
		v := JobView{
			ID:          j.ID,
			SiteID:      j.SiteID,
			URL:         j.URL,
			Host:        j.Host,
			Status:      j.Status,
			StatusLabel: j.Status.Label(),
			RunID:       j.RunID,
			Score:       j.Score,
			Grade:       j.Grade,
			Error:       j.Error,
			Started:     j.Started,
			Active:      j.Status.Active(),
		}
		end := j.Ended
		if end.IsZero() {
			end = time.Now()
		}
		v.Elapsed = end.Sub(j.Started)
		j.mu.Unlock()
		views = append(views, v)
		if limit > 0 && len(views) >= limit {
			break
		}
	}
	return views
}
