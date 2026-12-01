package export

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/b070nd/cvewatch/app/src/model"
	"github.com/b070nd/cvewatch/app/src/query"
)

type vexOut struct {
	Context    string `json:"@context"`
	ID         string `json:"@id"`
	Timestamp  string
	Version    int
	Statements []struct {
		Vulnerability struct {
			ID      string `json:"@id"`
			Name    string
			Aliases []string
		}
		Timestamp string
		Products  []struct {
			ID string `json:"@id"`
		}
		Status          string
		Justification   string
		ImpactStatement string `json:"impact_statement"`
		ActionStatement string `json:"action_statement"`
		StatusNotes     string `json:"status_notes"`
	}
}

func vexOf(t *testing.T, issues []query.Issue) (vexOut, string) {
	t.Helper()
	var buf bytes.Buffer
	if err := Write(&buf, "openvex", New(issues, now)); err != nil {
		t.Fatal(err)
	}
	var out vexOut
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out, buf.String()
}

func TestOpenVEXStatusMapping(t *testing.T) {
	tg := func(env model.Env, st model.Status, ap model.Applicability, mut func(*query.Target)) query.Target {
		x := query.Target{Vendor: "acme", Project: "shop", Env: env, Status: st, Applies: ap, Updated: now}
		if mut != nil {
			mut(&x)
		}
		return x
	}
	issues := []query.Issue{{
		ID: "CVE-2026-1", Aliases: []string{"GHSA-x"}, Untrusted: query.Untrusted{Title: "PHP bug"},
		Targets: []query.Target{
			tg("a-open", model.StatusOpen, model.AppAffected, func(x *query.Target) { x.Owner = "ann"; x.Ticket = "OPS-1" }),
			tg("b-fixed", model.StatusFixed, model.AppAffected, nil),
			tg("c-notaff", model.StatusNotAffected, model.AppAffected, func(x *query.Target) { x.Note = "not in execute path, proxy blocks it" }),
			tg("d-ignored", model.StatusIgnored, model.AppAffected, func(x *query.Target) { x.Note = "legacy" }),
			tg("e-range", model.StatusOpen, model.AppNotAffected, nil),
			tg("f-retired", model.StatusOpen, model.AppNotAffected, func(x *query.Target) { x.Retired = string(model.RetiredUninstalled) }),
			tg("g-unknown", model.StatusOpen, model.AppUnknown, nil),
		},
	}}
	out, raw := vexOf(t, issues)
	if out.Context != "https://openvex.dev/ns/v0.2.0" || out.Version != 1 || !strings.HasPrefix(out.ID, "urn:cvewatch:openvex:") || len(out.Statements) != 7 {
		t.Fatalf("doc: %s", raw)
	}
	type want struct{ product, status, justification string }
	for i, w := range []want{
		{"pkg:generic/acme/shop@a-open", "affected", ""},
		{"pkg:generic/acme/shop@b-fixed", "fixed", ""},
		{"pkg:generic/acme/shop@c-notaff", "not_affected", "vulnerable_code_not_in_execute_path"},
		{"pkg:generic/acme/shop@d-ignored", "affected", ""},
		{"pkg:generic/acme/shop@e-range", "not_affected", "vulnerable_code_not_present"},
		{"pkg:generic/acme/shop@f-retired", "not_affected", "component_not_present"},
		{"pkg:generic/acme/shop@g-unknown", "under_investigation", ""},
	} {
		s := out.Statements[i]
		if s.Products[0].ID != w.product || s.Status != w.status || s.Justification != w.justification {
			t.Errorf("statement %d = %s %s %s, want %+v", i, s.Products[0].ID, s.Status, s.Justification, w)
		}
		if s.Vulnerability.Name != "CVE-2026-1" || s.Vulnerability.ID != "https://nvd.nist.gov/vuln/detail/CVE-2026-1" || s.Vulnerability.Aliases[0] != "GHSA-x" {
			t.Errorf("statement %d vulnerability = %+v", i, s.Vulnerability)
		}
		switch w.status {
		case "affected":
			if s.ActionStatement == "" {
				t.Errorf("statement %d: affected needs an action statement", i)
			}
		case "not_affected":
			if s.Justification == "" || s.ImpactStatement == "" {
				t.Errorf("statement %d: not_affected needs a justification and impact statement", i)
			}
		}
	}
	if a := out.Statements[0].ActionStatement; !strings.Contains(a, "Owner: ann") || !strings.Contains(a, "OPS-1") {
		t.Errorf("action = %q", a)
	}
	if a := out.Statements[3].ActionStatement; !strings.Contains(a, "legacy") {
		t.Errorf("ignored action = %q", a)
	}
}

func TestOpenVEXDeterministicAndSorted(t *testing.T) {
	mk := func(id, project string) query.Issue {
		return query.Issue{ID: id, Targets: []query.Target{{Project: project, Env: model.EnvProd, Status: model.StatusOpen, Applies: model.AppAffected, Updated: now}}}
	}
	a := []query.Issue{mk("CVE-2026-2", "shop"), mk("CVE-2026-1", "shop"), mk("CVE-2026-1", "blog")}
	b := []query.Issue{a[2], a[0], a[1]}
	outA, rawA := vexOf(t, a)
	outB, rawB := vexOf(t, b)
	if rawA != rawB || outA.ID != outB.ID {
		t.Fatalf("order of input changes the output:\n%s\n%s", rawA, rawB)
	}
	var got []string
	for _, s := range outA.Statements {
		got = append(got, s.Vulnerability.Name+" "+s.Products[0].ID)
	}
	want := "CVE-2026-1 pkg:generic/blog@prod,CVE-2026-1 pkg:generic/shop@prod,CVE-2026-2 pkg:generic/shop@prod"
	if strings.Join(got, ",") != want {
		t.Errorf("order = %v", got)
	}
	later := New(a, now.Add(time.Hour))
	var buf bytes.Buffer
	if err := later.WriteOpenVEX(&buf); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), outA.ID) {
		t.Error("a different generation time must give a different @id")
	}
}

func TestOpenVEXEmpty(t *testing.T) {
	out, raw := vexOf(t, nil)
	if out.Statements == nil || !strings.Contains(raw, `"statements": []`) {
		t.Fatalf("empty = %s", raw)
	}
}
