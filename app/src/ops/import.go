package ops

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/b070nd/cvewatch/app/src/audit"
	"github.com/b070nd/cvewatch/app/src/findingsimport"
	"github.com/b070nd/cvewatch/app/src/model"
	"github.com/b070nd/cvewatch/app/src/report"
	"github.com/b070nd/cvewatch/app/src/store"
)

// Import is what importing a findings file did.
type Import struct {
	findingsimport.Outcome
	Tools   []string
	Warning error // saved, but a report file could not be rewritten
}

// ImportFindings merges a SARIF findings file into the project's findings in
// env, or in every environment of the project when env is empty.
func (s *Session) ImportFindings(project string, env model.Env, data []byte) (Import, error) {
	out, err := s.importOnce(project, env, data)
	if errors.Is(err, store.ErrConflict) { // another process saved first (SQLite): reload and redo once
		if rerr := s.reload(); rerr != nil {
			return Import{}, rerr
		}
		return s.importOnce(project, env, data)
	}
	return out, err
}

func (s *Session) importOnce(project string, env model.Env, data []byte) (Import, error) {
	if err := s.mayWrite(project); err != nil {
		return Import{}, err
	}
	if err := validateTarget(s.Cfg, project, env); err != nil {
		return Import{}, err
	}
	rep, err := findingsimport.Parse(data)
	if err != nil {
		return Import{}, err
	}
	p := s.Cfg.Projects[slices.IndexFunc(s.Cfg.Projects, func(p model.Project) bool { return p.Name == project })]
	envs := p.EffectiveEnvs()
	if env != "" {
		if !slices.Contains(envs, env) {
			return Import{}, fmt.Errorf("project %q has no environment %q", project, env)
		}
		envs = []model.Env{env}
	}
	now := s.Now()
	res := findingsimport.Apply(s.Ledger, rep, p, envs, now)
	ev := audit.Event{Time: now, Actor: s.Actor, Action: "import", Project: project, Env: string(env),
		Note: clean(strings.Join(rep.Tools, ", ")+": "+res.Summary(), 500)}
	if err := s.Audit.Append(ev); err != nil { // never change anything without a record
		s.reload()
		return Import{}, fmt.Errorf("audit log: %w", err)
	}
	out := Import{Outcome: res, Tools: rep.Tools}
	if len(res.Touched) == 0 {
		return out, nil
	}
	for _, id := range res.Touched {
		v := s.Ledger.Vuln(id)
		path, rerr := report.Write(s.Cfg.AlertsDir, v, s.Ledger.FindingsOf(id), now)
		if rerr != nil {
			out.Warning = rerr
			continue
		}
		v.ReportPath = path
	}
	if err := s.Commit(); err != nil {
		ev.Action, ev.Note = "import-failed", "not saved: "+err.Error()
		s.Audit.Append(ev)
		return Import{}, err
	}
	return out, nil
}
