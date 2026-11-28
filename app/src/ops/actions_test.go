package ops

import (
	"strings"
	"testing"
	"time"
)

func TestActionTableIsWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, a := range ActionTable {
		if a.Name == "" || a.MCP == "" || len(a.CLI) == 0 || seen[a.Name] {
			t.Errorf("%s: incomplete or repeated row", a.Name)
		}
		seen[a.Name] = true
		for _, f := range a.Fields {
			if f.Doc == "" || f.Example == "" {
				t.Errorf("%s.%s: needs a doc and an example", a.Name, f.Name)
			}
		}
		if got := len(a.Schema()["properties"].(map[string]any)); got != len(a.Fields) {
			t.Errorf("%s: schema has %d properties for %d fields", a.Name, got, len(a.Fields))
		}
	}
	if !seen["pin"] {
		t.Error("pin is missing")
	}
}

func TestEveryFieldHasADoc(t *testing.T) {
	for _, a := range ActionTable {
		for _, f := range a.Fields {
			if a.Doc(f.Name) != f.Doc || f.Doc == "" {
				t.Errorf("%s.%s: no doc", a.Name, f.Name)
			}
		}
		if a.Summary == "" {
			t.Errorf("%s: no summary", a.Name)
		}
	}
	if StatusAction.Doc("nope") != "" {
		t.Error("an unknown field has no doc")
	}
}

func TestClearValuesStillClear(t *testing.T) {
	a, err := ParseAssignment("-", "none", "-")
	if err != nil {
		t.Fatal(err)
	}
	_, ev, err := a.update()
	if err != nil || !strings.Contains(ev.Note, "due=0001-01-01") || !strings.Contains(ev.Note, "owner=") {
		t.Fatalf("%v %+v", err, ev)
	}
	if d, err := ParseDue("-"); err != nil || d.Kept() || !d.Value().IsZero() {
		t.Fatalf("- clears a due date: %+v %v", d, err)
	}
	if !strings.Contains(AssignAction.Doc("due"), "none") {
		t.Error("the due doc must say none clears")
	}
}

func TestParsersKeepClearAndSet(t *testing.T) {
	if !ParseOwner("").Kept() || !ParseTicket("").Kept() {
		t.Fatal("empty keeps")
	}
	if o := ParseOwner("-bob"); o.Kept() || o.Value() != "bob" {
		t.Fatalf("-bob sets bob: %+v", o)
	}
	if o := ParseOwner("-"); o.Kept() || o.Value() != "" {
		t.Fatalf("- clears: %+v", o)
	}
	if k := ParseTicket("-"); k.Kept() || k.Value() != "" {
		t.Fatalf("- clears: %+v", k)
	}
	if d, err := ParseDue("2026-11-30"); err != nil || d.Value() != time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC) {
		t.Fatalf("%+v %v", d, err)
	}
	if _, err := ParseAssignment("", "next week", ""); err == nil {
		t.Fatal("a bad due date is refused")
	}
}
