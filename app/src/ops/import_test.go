package ops

import (
	"errors"
	"strings"
	"testing"

	"github.com/b070nd/cvewatch/app/src/audit"
	"github.com/b070nd/cvewatch/app/src/config"
	"github.com/b070nd/cvewatch/app/src/findingsimport"
	"github.com/b070nd/cvewatch/app/src/model"
)

func sarifDoc(results ...string) []byte {
	return []byte("{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"Scan\"}},\"results\":[" + strings.Join(results, ",") + "]}]}")
}

const (
	resA = "{\"ruleId\":\"a\",\"level\":\"error\",\"message\":{\"text\":\"bad a\"},\"partialFingerprints\":{\"h\":\"1\"}}"
	resB = "{\"ruleId\":\"b\",\"level\":\"note\",\"message\":{\"text\":\"bad b\"},\"partialFingerprints\":{\"h\":\"2\"}}"
)

func TestImportFindingsAuditsOnceAndPersists(t *testing.T) {
	cfg, st := bundle(t, nil), seeded(t)
	s := open(t, cfg, st, "alice")
	out, err := s.ImportFindings("mw", "", sarifDoc(resA, resB))
	if err != nil || len(out.Added) != 2 || len(out.Touched) != 2 {
		t.Fatalf("out=%+v err=%v", out, err)
	}
	evs, err := audit.Open(cfg.DataDir).Events()
	if err != nil || len(evs) != 1 || evs[0].Action != "import" || evs[0].Project != "mw" || evs[0].Actor != "alice" || !strings.Contains(evs[0].Note, "added 2") {
		t.Fatalf("one audit record expected: %+v err=%v", evs, err)
	}
	reopened := open(t, cfg, st, "alice")
	for _, id := range out.Added {
		fs := reopened.Ledger.FindingsOf(id)
		if len(fs) != 1 || fs[0].Project != "mw" || fs[0].Env != model.EnvProd || !findingsimport.Is(reopened.Ledger.Vuln(id)) {
			t.Fatalf("%s not persisted: %+v", id, fs)
		}
	}
	if out.Warning != nil {
		t.Errorf("report: %v", out.Warning)
	}

	// the next scan drops one result
	out, err = reopened.ImportFindings("mw", "", sarifDoc(resA))
	if err != nil || len(out.Closed) != 1 || len(out.Unchanged) != 1 || len(out.Added) != 0 {
		t.Fatalf("out=%+v err=%v", out, err)
	}
	if f := reopened.Ledger.FindingsOf(out.Closed[0])[0]; f.Status != model.StatusFixed || f.ClosedBy() != model.AutoAbsent {
		t.Errorf("absent result: %+v", f)
	}
}

func TestImportFindingsEnvsAndTargets(t *testing.T) {
	cfg, st := bundle(t, nil), seeded(t)
	s := open(t, cfg, st, "alice")
	out, err := s.ImportFindings("shop", "", sarifDoc(resA))
	if err != nil || len(s.Ledger.FindingsOf(out.Added[0])) != len(model.LegacyEnvs) {
		t.Fatalf("every env of the project by default: %+v err=%v", out, err)
	}
	out, err = s.ImportFindings("shop", model.EnvDev, sarifDoc(resA, resB))
	if err != nil || len(out.Added) != 1 || len(out.Unchanged) != 1 {
		t.Fatalf("one env: %+v err=%v", out, err)
	}
	for name, c := range map[string]struct {
		project string
		env     model.Env
		data    []byte
	}{
		"project":     {"nope", "", sarifDoc(resA)},
		"env":         {"mw", model.EnvDev, sarifDoc(resA)},
		"invalid env": {"mw", "Prod!", sarifDoc(resA)},
		"no project":  {"", "", sarifDoc(resA)},
		"not sarif":   {"mw", "", []byte("hello")},
	} {
		if _, err := s.ImportFindings(c.project, c.env, c.data); err == nil {
			t.Errorf("%s must be rejected", name)
		}
	}
	if n, err := audit.Open(cfg.DataDir).Verify(); err != nil || n != 2 {
		t.Fatalf("a refused import leaves no record: n=%d err=%v", n, err)
	}
}

func TestImportFindingsNeedsWriteAccess(t *testing.T) {
	cfg := bundle(t, map[string]config.Grant{"bob": {Projects: []string{"shop"}, Write: true}, "carol": {Projects: []string{"*"}}})
	st := seeded(t)
	if _, err := open(t, cfg, st, "carol").ImportFindings("shop", "", sarifDoc(resA)); !errors.Is(err, ErrDenied) {
		t.Errorf("a reader must be denied: %v", err)
	}
	if _, err := open(t, cfg, st, "bob").ImportFindings("mw", "", sarifDoc(resA)); !errors.Is(err, ErrDenied) {
		t.Errorf("another project must be denied: %v", err)
	}
	if _, err := open(t, cfg, st, "bob").ImportFindings("shop", "", sarifDoc(resA)); err != nil {
		t.Errorf("a writer of the project may import: %v", err)
	}
}
