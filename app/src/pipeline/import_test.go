package pipeline_test

import (
	"strings"
	"testing"
	"time"

	"github.com/b070nd/cvewatch/app/src/findingsimport"
	"github.com/b070nd/cvewatch/app/src/model"
	"github.com/b070nd/cvewatch/app/src/testkit"
)

const importedDoc = "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"Scan\"}},\"results\":[" +
	"{\"ruleId\":\"sql-injection\",\"level\":\"error\",\"message\":{\"text\":\"query built from input\"},\"partialFingerprints\":{\"h\":\"1\"}," +
	"\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\"src/db.php\"},\"region\":{\"startLine\":12}}}]}]}]}"

func importInto(t *testing.T, g *testkit.Rig, project string) string {
	t.Helper()
	rep, err := findingsimport.Parse([]byte(importedDoc))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range g.Runner.Cfg.Projects {
		if p.Name == project {
			out := findingsimport.Apply(g.Ledger, rep, p, p.EffectiveEnvs(), g.Now)
			if len(out.Added) != 1 {
				t.Fatalf("import: %+v", out)
			}
			return out.Added[0]
		}
	}
	t.Fatalf("no project %s", project)
	return ""
}

func TestImportedFindingSurvivesCyclesAndIsAlerted(t *testing.T) {
	g := rig(t, "techs:\n  - name: php\n", map[string]string{"shop": phpProject, "blog": "name: blog\nenvs: [prod]\ntechs: [{name: php}]\n"}, nil)
	id := importInto(t, g, "shop")

	res := g.Run()
	if res.Alerted != 1 || g.Channel.Alerts() != 1 {
		t.Fatalf("an import is alerted like any finding: %+v alerts=%d", res, g.Channel.Alerts())
	}
	for range 2 {
		g.Run()
	}
	fs := g.Findings(id)
	if len(fs) != 1 || fs[0].Project != "shop" || fs[0].Status != model.StatusOpen || fs[0].Applies != model.AppAffected {
		t.Fatalf("a cycle must leave it as it is: %+v", fs)
	}
	if g.Channel.Alerts() != 1 {
		t.Errorf("alerted once, not every cycle: %d", g.Channel.Alerts())
	}
	if v := g.Ledger.Vuln(id); v == nil || !strings.Contains(fs[0].Reasons[0], "src/db.php:12") {
		t.Errorf("record or reason lost: %+v %+v", v, fs[0])
	}
	if n := g.Ledger.Prune(g.Now.Add(24 * time.Hour)); n != 0 || g.Ledger.Vuln(id) == nil {
		t.Errorf("prune must keep a record that has findings: %d", n)
	}
}

func TestRevalidateLeavesImportedFindingsAlone(t *testing.T) {
	g := quiet(t, phpProject, redisTechs)
	id := importInto(t, g, "shop")

	// a since date after the import, and a tech that no longer exists in the project
	g.Write("config/projects/shop.yaml", "name: shop\nenvs: [prod]\nsince: 2027-01-01\ntechs: [{name: redis}]\n")
	g.Reload()
	rv := revalidate(t, g, true)
	if rv.Closed != 0 || rv.Reconciled != 0 {
		t.Fatalf("revalidation must not touch it: %+v", rv)
	}
	g.Run()
	fs := g.Findings(id)
	if len(fs) != 1 || fs[0].Status != model.StatusOpen || fs[0].ClosedBy() != "" {
		t.Fatalf("still open and not auto-closed: %+v", fs)
	}
}
