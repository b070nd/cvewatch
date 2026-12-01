// Package findingsimport turns the findings file of a scanner (SARIF 2.1.0)
// into first-party findings of a project, and keeps them in step with the
// next file of the same scanner.
package findingsimport

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/b070nd/cvewatch/app/src/ledger"
	"github.com/b070nd/cvewatch/app/src/model"
)

// Prefix starts the id of every imported finding.
const Prefix = "SARIF-"

const (
	sourceType   = "sarif"
	sourcePrefix = sourceType + ":" // Ref.Source holds this and the tool name
)

// Is reports whether v came from an import: cycles leave such records alone,
// because no feed or inventory can confirm or retire them.
func Is(v *model.Vulnerability) bool { return Tool(v) != "" }

// Tool is the scanner that reported v; empty when v is not an import.
func Tool(v *model.Vulnerability) string {
	if v == nil || len(v.Refs) == 0 {
		return ""
	}
	if !strings.HasPrefix(v.Refs[0].Source, sourcePrefix) {
		return ""
	}
	return strings.TrimPrefix(v.Refs[0].Source, sourcePrefix)
}

// Outcome says what an import did, as the ids of the findings it touched.
type Outcome struct {
	Added     []string // new to the project
	Unchanged []string // already there, status and workflow kept
	Reopened  []string // closed by an earlier import and reported again
	Closed    []string // reported before, absent now: closed as fixed
	Touched   []string // ids whose record or findings changed, for their reports
}

func (o Outcome) Summary() string {
	return fmt.Sprintf("added %d, unchanged %d, reopened %d, closed %d", len(o.Added), len(o.Unchanged), len(o.Reopened), len(o.Closed))
}

// Apply merges a report into the project's findings in envs. Results that are
// there keep their status and workflow, new ones are added, ones a person did
// not close and the report no longer lists are closed as fixed, and ones
// closed that way come back when listed again.
func Apply(l *ledger.Ledger, rep Report, p model.Project, envs []model.Env, now time.Time) Outcome {
	var added, unchanged, reopened, closed, touched = set{}, set{}, set{}, set{}, set{}
	present := set{}
	for _, is := range rep.Issues {
		present[is.ID] = true
		v := l.Lookup([]string{is.ID})
		if v == nil {
			v = l.Create(itemOf(is, now), now, nil)
		} else if refresh(v, is) {
			touched[v.ID] = true
		}
		for _, env := range envs {
			f := model.NewFinding(v.ID, p.Name, env, nil, model.AppAffected, []string{is.Reason}, now)
			f.Matched = []string{is.Location}
			f.DefaultOwner(p.OwnerIn(env), now)
			switch have, ok := find(l, v.ID, p.Name, env); {
			case !ok:
				l.AddFinding(f)
				added[v.ID], touched[v.ID] = true, true
			case have.ClosedBy() == model.AutoAbsent:
				l.Mutate(have.Key(), func(f *model.Finding) { f.AutoReopen("reported again by "+is.Tool, now) })
				reopened[v.ID], touched[v.ID] = true, true
			default:
				unchanged[v.ID] = true
			}
		}
	}
	for _, f := range l.Findings() {
		v := l.Vuln(f.VulnID)
		if f.Project != p.Name || !slices.Contains(envs, f.Env) || f.Status != model.StatusOpen || !slices.Contains(rep.Tools, Tool(v)) || present[f.VulnID] {
			continue
		}
		l.Mutate(f.Key(), func(f *model.Finding) {
			f.AutoClose(model.StatusFixed, model.AutoAbsent, "no longer reported by "+Tool(v), now)
		})
		closed[f.VulnID], touched[f.VulnID] = true, true
	}
	for id := range added { // a result new in one env and known in another counts as added
		delete(reopened, id)
		delete(unchanged, id)
	}
	for id := range reopened {
		delete(unchanged, id)
	}
	return Outcome{Added: added.sorted(), Unchanged: unchanged.sorted(), Reopened: reopened.sorted(), Closed: closed.sorted(), Touched: touched.sorted()}
}

func itemOf(is Issue, now time.Time) model.Item {
	return model.Item{SourceID: sourcePrefix + is.Tool, SourceType: sourceType, URL: is.HelpURI, Title: is.Title, Summary: is.Summary,
		IDs: []string{is.ID}, Published: now, Severity: is.Severity, CVSS: is.CVSS}
}

// refresh takes the scanner's latest wording and rating; it reports a change.
func refresh(v *model.Vulnerability, is Issue) bool {
	if v.Title == is.Title && v.Summary == is.Summary && v.Severity == is.Severity && v.CVSS == is.CVSS {
		return false
	}
	v.Title, v.Summary, v.Severity, v.CVSS = is.Title, is.Summary, is.Severity, is.CVSS
	return true
}

func find(l *ledger.Ledger, id, project string, env model.Env) (model.Finding, bool) {
	for _, f := range l.FindingsOf(id) {
		if f.Project == project && f.Env == env {
			return f, true
		}
	}
	return model.Finding{}, false
}

type set map[string]bool

func (s set) sorted() []string {
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
