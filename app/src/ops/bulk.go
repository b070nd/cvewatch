package ops

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/b070nd/cvewatch/app/src/audit"
	"github.com/b070nd/cvewatch/app/src/ledger"
	"github.com/b070nd/cvewatch/app/src/model"
	"github.com/b070nd/cvewatch/app/src/query"
	"github.com/b070nd/cvewatch/app/src/report"
	"github.com/b070nd/cvewatch/app/src/store"
)

// StatusChanges are the changes that give every listed issue the status: on
// its open environments, or on the closed ones when reopening. The issues are
// rows of a listing, so each change names exactly what its reader saw.
func StatusChanges(issues []query.Issue, st model.Status, note string) []Change {
	var out []Change
	for _, is := range issues {
		for _, t := range is.Targets {
			if (st == model.StatusOpen) == (t.Status == model.StatusOpen) {
				continue
			}
			out = append(out, Change{ID: is.ID, Project: t.Project, Env: t.Env, Status: st, Note: note})
		}
	}
	return out
}

type Outcome struct {
	Findings int
	Done     []string // "project\x00id" of each issue whose every requested change landed
	Warning  error    // saved, but a report file could not be rewritten
}

func doneKey(project, id string) string { return project + "\x00" + id }

func changeName(id, project string, env model.Env) string {
	if env == "" {
		return id + " in " + project
	}
	return id + " in " + project + "/" + string(env)
}

// ResolveAll applies the changes all or none: if any is refused nothing is saved.
func (s *Session) ResolveAll(cs []Change) (Outcome, error) {
	run := func() (Outcome, error) {
		return s.bulkOnce(len(cs), func(i int) string { return doneKey(cs[i].Project, cs[i].ID) },
			func(i int) string { return changeName(cs[i].ID, cs[i].Project, cs[i].Env) },
			func(i int) (int, string, audit.Event, error) { return s.resolveInMemory(cs[i]) })
	}
	res, err := run()
	if errors.Is(err, store.ErrConflict) { // another process saved first (SQLite): reload and redo once
		if rerr := s.reload(); rerr != nil {
			return Outcome{}, rerr
		}
		return run()
	}
	return res, err
}

// Assignments gives every listed issue the template's edits on each of its open environments.
func Assignments(issues []query.Issue, tmpl Assignment) []Assignment {
	var out []Assignment
	for _, is := range issues {
		for _, t := range is.Targets {
			if t.Status == model.StatusOpen {
				a := tmpl
				a.ID, a.Project, a.Env = is.ID, t.Project, t.Env
				out = append(out, a)
			}
		}
	}
	return out
}

// AssignAll applies the assignments all or none, like ResolveAll.
func (s *Session) AssignAll(as []Assignment) (Outcome, error) {
	run := func() (Outcome, error) {
		return s.bulkOnce(len(as), func(i int) string { return doneKey(as[i].Project, as[i].ID) },
			func(i int) string { return changeName(as[i].ID, as[i].Project, as[i].Env) },
			func(i int) (int, string, audit.Event, error) { return s.assignInMemory(as[i]) })
	}
	res, err := run()
	if errors.Is(err, store.ErrConflict) {
		if rerr := s.reload(); rerr != nil {
			return Outcome{}, rerr
		}
		return run()
	}
	return res, err
}

func (s *Session) bulkOnce(count int, key, name func(i int) string, one func(i int) (int, string, audit.Event, error)) (Outcome, error) {
	var (
		res     Outcome
		events  []audit.Event
		changed []string // vulnerability ids, in the order first touched
	)
	now := s.Now()
	for i := range count {
		n, id, ev, err := one(i)
		if err != nil {
			if rerr := s.reload(); rerr != nil { // undo the changes already made in memory
				return Outcome{}, rerr
			}
			return Outcome{}, fmt.Errorf("change %d of %d (%s) was refused, nothing was saved: %w", i+1, count, name(i), err)
		}
		events = append(events, ev)
		res.Findings += n
		if !slices.Contains(changed, id) {
			changed = append(changed, id)
		}
	}
	for i, ev := range events {
		if err := s.Audit.Append(ev); err != nil { // never change anything without a record: nothing of this run is saved
			for _, done := range events[:i] {
				done.Action, done.Note = done.Action+"-failed", "not saved: the audit log could not be written"
				s.Audit.Append(done)
			}
			s.reload()
			return Outcome{}, fmt.Errorf("audit log: %w", err)
		}
	}
	if len(events) > 0 {
		for _, id := range changed {
			v := s.Ledger.Vuln(id)
			path, err := report.Write(s.Cfg.AlertsDir, v, s.Ledger.FindingsOf(id), now)
			if err != nil {
				res.Warning = err
				continue
			}
			v.ReportPath = path
		}
		if err := s.Commit(); err != nil {
			for _, ev := range events { // the log must not claim what did not land
				ev.Action, ev.Note = ev.Action+"-failed", "not saved: "+err.Error()
				s.Audit.Append(ev)
			}
			return Outcome{}, err
		}
	}
	seen := map[string]bool{}
	for i := range count {
		if k := key(i); !seen[k] {
			seen[k] = true
			res.Done = append(res.Done, k)
		}
	}
	return res, nil
}

// resolveInMemory checks one status change and makes it in the ledger,
// without recording or saving it. It returns how many findings changed, the
// vulnerability's id and the audit event to record.
func (s *Session) resolveInMemory(c Change) (int, string, audit.Event, error) {
	if err := s.mayWrite(c.Project); err != nil {
		return 0, "", audit.Event{}, err
	}
	if err := c.validate(s.Cfg); err != nil {
		return 0, "", audit.Event{}, err
	}
	v := s.Ledger.Lookup([]string{strings.ToUpper(strings.TrimSpace(c.ID))})
	if v == nil {
		return 0, "", audit.Event{}, fmt.Errorf("unknown vulnerability %q", c.ID)
	}
	now, note := s.Now(), clean(c.Note, 500)
	n, err := s.Ledger.Update(v.ID, c.Project, c.Env, ledger.Update{Status: &c.Status, Note: &note, Actor: s.Actor}, now)
	if err != nil {
		return 0, "", audit.Event{}, err
	}
	return n, v.ID, audit.Event{Time: now, Actor: s.Actor, Action: "status", Vuln: v.ID, Project: c.Project, Env: string(c.Env),
		Status: string(c.Status), Note: note}, nil
}
