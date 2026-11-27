package tui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fieldCase struct {
	Field string `json:"field"`
	Value string `json:"value"`
	Err   string `json:"err"`
}

func fieldCases(t *testing.T) []fieldCase {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "projectfile", "testdata", "field_cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cs []fieldCase
	if err := json.Unmarshal(b, &cs); err != nil {
		t.Fatal(err)
	}
	return cs
}

// sameVerdict says a front end accepted or refused a case with the error text of projectfile.Op.Check.
func sameVerdict(t *testing.T, front string, c fieldCase, got error, want error) {
	t.Helper()
	if (got == nil) != (c.Err == "") {
		t.Fatalf("%s %s %q: got %v, want error containing %q", front, c.Field, c.Value, got, c.Err)
	}
	if got != nil && (!strings.Contains(got.Error(), c.Err) || got.Error() != want.Error()) {
		t.Fatalf("%s %s %q: error %q, want %q", front, c.Field, c.Value, got, want)
	}
}

func TestTUIPromptsGiveTheVerdictOfTheFieldRules(t *testing.T) {
	for _, c := range fieldCases(t) {
		var vals []string
		m := &app{}
		p := projectRow{}
		switch c.Field {
		case "vendor":
			m.promptVendor(p)
			vals = []string{c.Value}
		case "owner":
			m.promptOwner(p)
			vals = []string{c.Value, ""}
		case "update-every":
			m.promptUpdate(p)
			vals = []string{c.Value, "yes"}
		default:
			continue // the editor has no profile prompt
		}
		_, ops, got := m.prm.build(vals)
		var want error
		if len(ops) == 1 {
			want = ops[0].Check()
		} else {
			want = got
		}
		sameVerdict(t, "tui", c, got, want)
	}
}
