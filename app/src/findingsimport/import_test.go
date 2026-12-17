package findingsimport

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/b070nd/cvewatch/app/src/ledger"
	"github.com/b070nd/cvewatch/app/src/model"
)

var t0 = time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)

const sample = `{
  "version": "2.1.0",
  "runs": [{
    "tool": {"driver": {"name": "Semgrep OSS", "rules": [
      {"id": "sqli", "shortDescription": {"text": "SQL injection"}, "helpUri": "https://rules.example/sqli",
       "properties": {"security-severity": "9.1"}},
      {"id": "todo", "defaultConfiguration": {"level": "note"}}
    ]}},
    "results": [
      {"ruleId": "sqli", "level": "warning", "message": {"text": "tainted query"},
       "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/db.php"}, "region": {"startLine": 42}}}],
       "partialFingerprints": {"primaryLocationLineHash": "abc123"}},
      {"ruleId": "todo", "ruleIndex": 1, "message": {"text": "left a TODO"},
       "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/a.php"}, "region": {"startLine": 7}}}]},
      {"ruleId": "other", "level": "error", "message": {"text": "bad"}, "properties": {"security-severity": 5.5}},
      {"ruleId": "quiet", "level": "none", "message": {"text": "fine"}}
    ]
  }]
}`

func parse(t *testing.T, doc string) Report {
	t.Helper()
	rep, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func byRule(rep Report, rule string) Issue {
	for _, is := range rep.Issues {
		if is.Rule == rule {
			return is
		}
	}
	return Issue{}
}

func TestParseMapsSeverityAndText(t *testing.T) {
	rep := parse(t, sample)
	if !slices.Equal(rep.Tools, []string{"Semgrep OSS"}) || len(rep.Issues) != 4 {
		t.Fatalf("tools %v, issues %d", rep.Tools, len(rep.Issues))
	}
	cases := map[string]model.Severity{
		"sqli":  model.SevCritical, // the rule's security-severity 9.1 beats the warning level
		"todo":  model.SevLow,      // the rule's default level, note
		"other": model.SevMedium,   // the result's numeric security-severity 5.5 beats the error level
		"quiet": model.SevUnknown,
	}
	for rule, want := range cases {
		if got := byRule(rep, rule).Severity; got != want {
			t.Errorf("%s: severity %s, want %s", rule, got, want)
		}
	}
	sq := byRule(rep, "sqli")
	if sq.Title != "SQL injection" || sq.Location != "src/db.php:42" || sq.HelpURI != "https://rules.example/sqli" || sq.CVSS != 9.1 {
		t.Errorf("sqli: %+v", sq)
	}
	if sq.Summary != "tainted query (src/db.php:42)" || sq.Reason != "reported by Semgrep OSS rule sqli at src/db.php:42" {
		t.Errorf("sqli text: %q / %q", sq.Summary, sq.Reason)
	}
	if got := byRule(rep, "todo").Title; got != "left a TODO" {
		t.Errorf("a rule without a short description takes the message, got %q", got)
	}
}

func TestParseLevels(t *testing.T) {
	for level, want := range map[string]model.Severity{"error": model.SevHigh, "warning": model.SevMedium, "note": model.SevLow, "none": model.SevUnknown, "": model.SevMedium} {
		doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","level":"` + level + `","message":{"text":"m"}}]}]}`
		if got := parse(t, doc).Issues[0].Severity; got != want {
			t.Errorf("level %q: %s, want %s", level, got, want)
		}
	}
}

func TestParseIDsAreStableAndDistinct(t *testing.T) {
	a, b := parse(t, sample), parse(t, sample)
	for i := range a.Issues {
		if a.Issues[i].ID != b.Issues[i].ID {
			t.Errorf("id changed between parses: %s vs %s", a.Issues[i].ID, b.Issues[i].ID)
		}
		if id := a.Issues[i].ID; !strings.HasPrefix(id, "SARIF-SEMGREP-OSS-") || id != strings.ToUpper(id) {
			t.Errorf("id %q is not an upper case SARIF-<tool>-<hash>", id)
		}
	}
	seen := map[string]bool{}
	for _, is := range a.Issues {
		seen[is.ID] = true
	}
	if len(seen) != 4 {
		t.Errorf("ids collide: %v", seen)
	}
}

func TestIDFollowsFingerprintNotPlace(t *testing.T) {
	doc := func(uri, line, fp string) string {
		return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[{"ruleId":"r","message":{"text":"m"},` +
			`"locations":[{"physicalLocation":{"artifactLocation":{"uri":"` + uri + `"},"region":{"startLine":` + line + `}}}]` + fp + `}]}]}`
	}
	fp := `,"partialFingerprints":{"h":"1"}`
	if parse(t, doc("a.go", "1", fp)).Issues[0].ID != parse(t, doc("b.go", "9", fp)).Issues[0].ID {
		t.Error("with fingerprints the id must not depend on the location")
	}
	if parse(t, doc("a.go", "1", "")).Issues[0].ID == parse(t, doc("a.go", "2", "")).Issues[0].ID {
		t.Error("without fingerprints the line is part of the identity")
	}
	other := `,"partialFingerprints":{"h":"2"}`
	if parse(t, doc("a.go", "1", fp)).Issues[0].ID == parse(t, doc("a.go", "1", other)).Issues[0].ID {
		t.Error("a different fingerprint is a different finding")
	}
}

func TestParseRejects(t *testing.T) {
	for name, doc := range map[string]string{
		"not json": "hello", "no version": `{"runs":[]}`, "old version": `{"version":"1.0.0","runs":[{}]}`, "no runs": `{"version":"2.1.0","runs":[]}`,
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestParseDuplicateResultsCountOnce(t *testing.T) {
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[
	  {"ruleId":"r","message":{"text":"m"},"partialFingerprints":{"h":"1"}},{"ruleId":"r","message":{"text":"m"},"partialFingerprints":{"h":"1"}}]}]}`
	if n := len(parse(t, doc).Issues); n != 1 {
		t.Errorf("%d issues, want 1", n)
	}
}

func newProject() model.Project {
	return model.Project{Name: "shop", Owner: "team-a", Envs: []model.Env{"dev", "prod"}}
}

func apply(l *ledger.Ledger, doc string, now time.Time, envs ...model.Env) Outcome {
	rep, err := Parse([]byte(doc))
	if err != nil {
		panic(err)
	}
	return Apply(l, rep, newProject(), envs, now)
}

func TestApplyAddsFindings(t *testing.T) {
	l := ledger.New(ledger.State{})
	out := apply(l, sample, t0, "dev", "prod")
	if len(out.Added) != 4 || len(out.Unchanged)+len(out.Reopened)+len(out.Closed) != 0 {
		t.Fatalf("outcome %+v", out)
	}
	if got := len(l.Findings()); got != 8 {
		t.Fatalf("%d findings, want 4 results in 2 envs", got)
	}
	id := byRule(parse(t, sample), "sqli").ID
	v := l.Vuln(id)
	if !Is(v) || Tool(v) != "Semgrep OSS" || v.Severity != model.SevCritical || v.CVSS != 9.1 || !v.Published.Equal(t0) {
		t.Fatalf("vulnerability %+v", v)
	}
	if v.Refs[0].Kind != model.RefAdvisory || v.Refs[0].URL != "https://rules.example/sqli" {
		t.Errorf("ref %+v", v.Refs[0])
	}
	f := l.FindingsOf(id)[0]
	if f.Status != model.StatusOpen || f.Applies != model.AppAffected || !slices.Equal(f.Matched, []string{"src/db.php:42"}) ||
		len(f.Reasons) != 1 || f.Reasons[0] != "reported by Semgrep OSS rule sqli at src/db.php:42" || f.Owner != "team-a" {
		t.Errorf("finding %+v", f)
	}
	if err := f.Check(); err != nil {
		t.Error(err)
	}
}

func TestReimportKeepsWorkflowAndClosesTheAbsent(t *testing.T) {
	l := ledger.New(ledger.State{})
	apply(l, sample, t0, "dev")
	rep := parse(t, sample)
	keep, gone := byRule(rep, "sqli").ID, byRule(rep, "todo").ID
	st, note := model.StatusIgnored, "accepted risk"
	if _, err := l.Update(keep, "shop", "dev", ledger.Update{Status: &st, Note: &note, Actor: "me"}, t0); err != nil {
		t.Fatal(err)
	}
	owner := "alice"
	if _, err := l.Update(gone, "shop", "dev", ledger.Update{Owner: &owner, Actor: "me"}, t0); err != nil {
		t.Fatal(err)
	}

	// the next scan lists the first result again and no longer lists the rest
	next := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep OSS"}},"results":[
	  {"ruleId":"sqli","message":{"text":"tainted query"},"partialFingerprints":{"primaryLocationLineHash":"abc123"}}]}]}`
	out := apply(l, next, t0.Add(time.Hour), "dev")
	if !slices.Equal(out.Unchanged, []string{keep}) || len(out.Added) != 0 || len(out.Closed) != 3 {
		t.Fatalf("outcome %+v", out)
	}
	if f := l.FindingsOf(keep)[0]; f.Status != model.StatusIgnored || f.Note != note || f.Auto {
		t.Errorf("a person's status must survive: %+v", f)
	}
	f := l.FindingsOf(gone)[0]
	if f.Status != model.StatusFixed || !f.Auto || f.ClosedBy() != model.AutoAbsent || f.Owner != "alice" {
		t.Errorf("an absent result closes as fixed and keeps its workflow: %+v", f)
	}
	if err := f.Check(); err != nil {
		t.Error(err)
	}
	if again := apply(l, next, t0.Add(2*time.Hour), "dev"); len(again.Closed) != 0 || len(again.Added) != 0 {
		t.Errorf("a repeated import changes nothing: %+v", again)
	}

	// they come back
	out = apply(l, sample, t0.Add(3*time.Hour), "dev")
	if len(out.Reopened) != 3 || slices.Contains(out.Reopened, keep) || len(out.Added) != 0 {
		t.Fatalf("outcome %+v", out)
	}
	if f := l.FindingsOf(gone)[0]; f.Status != model.StatusOpen || f.Auto || f.Owner != "alice" {
		t.Errorf("reopened: %+v", f)
	}
}

func TestReimportLeavesOtherScopesAlone(t *testing.T) {
	l := ledger.New(ledger.State{})
	apply(l, sample, t0, "dev", "prod")
	other := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Other Tool"}},"results":[{"ruleId":"r","message":{"text":"m"}}]}]}`
	out := apply(l, other, t0, "dev")
	if len(out.Closed) != 0 || len(out.Added) != 1 {
		t.Fatalf("another tool's import must not close these: %+v", out)
	}
	empty := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep OSS"}},"results":[]}]}`
	rep := parse(t, empty)
	if out := Apply(l, rep, model.Project{Name: "other", Envs: []model.Env{"dev"}}, []model.Env{"dev"}, t0); len(out.Closed) != 0 {
		t.Errorf("another project's findings stay: %+v", out)
	}
	out = apply(l, empty, t0, "dev")
	if len(out.Closed) != 4 {
		t.Fatalf("a clean run closes what it reported: %+v", out)
	}
	for _, f := range l.Findings() {
		want := f.Env == "dev" && Tool(l.Vuln(f.VulnID)) == "Semgrep OSS"
		if got := f.Status == model.StatusFixed; got != want {
			t.Errorf("%s %s: closed=%v", f.VulnID, f.Env, got)
		}
	}
}

func TestReimportKeepsAPersonsCloseAndRefreshesRating(t *testing.T) {
	l := ledger.New(ledger.State{})
	apply(l, sample, t0, "dev")
	id := byRule(parse(t, sample), "sqli").ID
	st := model.StatusFixed
	if _, err := l.Update(id, "shop", "dev", ledger.Update{Status: &st, Actor: "me"}, t0); err != nil {
		t.Fatal(err)
	}
	louder := strings.Replace(sample, "9.1", "7.2", 1)
	out := apply(l, louder, t0.Add(time.Hour), "dev")
	if len(out.Reopened) != 0 || !slices.Contains(out.Unchanged, id) || !slices.Contains(out.Touched, id) {
		t.Fatalf("outcome %+v", out)
	}
	if f := l.FindingsOf(id)[0]; f.Status != model.StatusFixed {
		t.Errorf("a result a person closed stays closed: %+v", f)
	}
	if v := l.Vuln(id); v.Severity != model.SevHigh || v.CVSS != 7.2 {
		t.Errorf("rating not refreshed: %+v", v)
	}
}

func TestIsOnlyForImports(t *testing.T) {
	if Is(nil) || Is(&model.Vulnerability{}) || Is(&model.Vulnerability{Refs: []model.Ref{{Source: "nvd"}}}) {
		t.Error("only a sarif ref makes an import")
	}
}
