package projectfile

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
	b, err := os.ReadFile(filepath.Join("testdata", "field_cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cs []fieldCase
	if err := json.Unmarshal(b, &cs); err != nil {
		t.Fatal(err)
	}
	return cs
}

func opFor(c fieldCase) Op {
	switch c.Field {
	case "vendor":
		return Op{Kind: KindSetVendor, Vendor: c.Value}
	case "owner":
		return Op{Kind: KindSetOwner, Owner: c.Value}
	case "profile":
		return Op{Kind: KindSetProfile, Profile: c.Value}
	}
	return Op{Kind: KindSetUpdate, Every: c.Value}
}

func TestFieldRulesAreOneVerdictForCheckAndApply(t *testing.T) {
	for _, c := range fieldCases(t) {
		op := opFor(c)
		chk := op.Check()
		if (chk == nil) != (c.Err == "") || (chk != nil && !strings.Contains(chk.Error(), c.Err)) {
			t.Fatalf("Check %s %q: %v, want %q", c.Field, c.Value, chk, c.Err)
		}
		f := mustParse(t, "name: shop\nenvs: [dev, prod]\n")
		err := f.Apply(op)
		if (err == nil) != (chk == nil) || (err != nil && !strings.Contains(err.Error(), chk.Error())) {
			t.Fatalf("Apply %s %q: %v, Check: %v", c.Field, c.Value, err, chk)
		}
	}
}

func TestOwnerAndProfileFlagForms(t *testing.T) {
	for in, want := range map[string][2]string{"ann": {"", "ann"}, "prod=ann": {"prod", "ann"}, "Prod=ann": {"", "Prod=ann"}, "prod=": {"prod", ""}} {
		env, name := ParseOwnerFlag(in)
		if string(env) != want[0] || name != want[1] {
			t.Errorf("%q: %q %q, want %q", in, env, name, want)
		}
	}
	if ParseProfileFlag("default") != "" || ParseProfileFlag("strict") != "strict" {
		t.Error("profile flag")
	}
}
