package main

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
	b, err := os.ReadFile(filepath.Join("..", "..", "projectfile", "testdata", "field_cases.json"))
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

func TestCLIFlagsGiveTheVerdictOfTheFieldRules(t *testing.T) {
	for _, c := range fieldCases(t) {
		e, got := parseProjectEdit([]string{"shop", "-" + c.Field, c.Value})
		var want error
		if len(e.ops) == 1 {
			want = e.ops[0].Check()
		} else {
			want = got
		}
		sameVerdict(t, "cli", c, got, want)
	}
}
