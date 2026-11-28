package testkit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type FieldCase struct {
	Field string `json:"field"`
	Value string `json:"value"`
	Err   string `json:"err"`
}

func FieldCases(t *testing.T) []FieldCase {
	t.Helper()
	_, here, _, _ := runtime.Caller(0)
	b, err := os.ReadFile(filepath.Join(filepath.Dir(here), "..", "projectfile", "testdata", "field_cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cs []FieldCase
	if err := json.Unmarshal(b, &cs); err != nil {
		t.Fatal(err)
	}
	return cs
}

// SameVerdict says a front end accepted or refused a case with the error text of projectfile.Op.Check.
func SameVerdict(t *testing.T, front string, c FieldCase, got, want error) {
	t.Helper()
	if (got == nil) != (c.Err == "") {
		t.Fatalf("%s %s %q: got %v, want error containing %q", front, c.Field, c.Value, got, c.Err)
	}
	if got != nil && (!strings.Contains(got.Error(), c.Err) || got.Error() != want.Error()) {
		t.Fatalf("%s %s %q: error %q, want %q", front, c.Field, c.Value, got, want)
	}
}
