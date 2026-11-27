package ops

import (
	"strings"
	"testing"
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

func TestClearValuesStillClear(t *testing.T) {
	if ClearMark != "-" || ClearDue != "none" {
		t.Fatal("the accepted clear values changed")
	}
	_, ev, err := Assignment{Owner: ClearMark, Ticket: ClearMark, Due: ClearDue}.update()
	if err != nil || !strings.Contains(ev.Note, "due=0001-01-01") {
		t.Fatalf("%v %+v", err, ev)
	}
	if !strings.Contains(Action("assign").Doc("due"), ClearDue) || !strings.Contains(ActionUsage(), "pin ID -project P [-off]") {
		t.Error("docs and usage must come from the table")
	}
}
