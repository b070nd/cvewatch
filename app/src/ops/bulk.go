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

// Outcome says what a finding write did. The write itself returns an error
// only when nothing was committed; Warning is a failure after the save.
type Outcome struct {
	Findings int      // findings changed
	Done     []string // bulk writes: "project\x00id" of each issue whose every requested change landed
	// Warning is set when everything was saved but a report file could not
	// be rewritten.
	Warning error
}

func doneKey(project, id string) string { return project + "\x00" + id }

// ResolveAll applies status changes as one operation: each is checked and
// recorded in the audit trail on its own, the reports of the issues are
// rewritten once, and the ledger is saved once. It stops at the first change
// that is refused; what was applied before it is saved, and the error says
// how far it got.
func (s *Session) ResolveAll(cs []Change) (Outcome, error) {
	run := func() (Outcome, error) {
		return s.bulkOnce(len(cs), func(i int) string { return doneKey(cs[i].Project, cs[i].ID) },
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

// Assignments are the assignments that give every listed issue the owner,
// due date and ticket on each of its open environments. Empty keeps a value,
// "-" clears it, as in Assign.
func Assignments(issues []query.Issue, owner, due, ticket string) []Assignment {
	var out []Assignment
	for _, is := range issues {
		for _, t := range is.Targets {
			if t.Status == model.StatusOpen {
				out = append(out, Assignment{ID: is.ID, Project: t.Project, Env: t.Env, Owner: owner, Due: due, Ticket: ticket})
			}
		}
	}
	return out
}

// AssignAll applies assignments as one operation, like ResolveAll: each is
// checked and audited on its own, the reports are rewritten once and the
// ledger is saved once. It stops at the first one refused.
func (s *Session) AssignAll(as []Assignment) (Outcome, error) {
	run := func() (Outcome, error) {
		return s.bulkOnce(len(as), func(i int) string { return doneKey(as[i].Project, as[i].ID) },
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

// bulkOnce runs n changes in memory, records each in the audit trail,
// rewrites the reports of the issues touched and saves once. An issue is done
// when every one of its changes (by key) landed.
func (s *Session) bulkOnce(count int, key func(i int) string, one func(i int) (int, string, audit.Event, error)) (Outcome, error) {
	var (
		res     Outcome
		applied int
		events  []audit.Event
		changed []string // vulnerability ids, in the order first touched
		refused error
	)
	now := s.Now()
	for i := range count {
		n, id, ev, err := one(i)
		if err != nil {
			refused = err
			break
		}
		if err := s.Audit.Append(ev); err != nil { // never change anything without a record: nothing of this run is saved
			for _, done := range events {
				done.Action, done.Note = done.Action+"-failed", "not saved: the audit log could not be written"
				s.Audit.Append(done)
			}
			return Outcome{}, fmt.Errorf("audit log: %w", err)
		}
		events = append(events, ev)
		applied++
		res.Findings += n
		if !slices.Contains(changed, id) {
			changed = append(changed, id)
		}
	}
	if applied > 0 {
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
	left := map[string]int{}
	for i := range count {
		left[key(i)]++
	}
	for i := range applied {
		k := key(i)
		if left[k]--; left[k] == 0 {
			res.Done = append(res.Done, k)
		}
	}
	if refused != nil {
		if applied > 0 {
			refused = fmt.Errorf("%d of %d changes written, then: %w", applied, count, refused)
		}
		return res, refused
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
