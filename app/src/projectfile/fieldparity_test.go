package projectfile

import (
	"strings"
	"testing"

	"github.com/b070nd/cvewatch/app/src/model"
	"github.com/b070nd/cvewatch/app/src/testkit"
)

func opFor(c testkit.FieldCase) Op {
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
	for _, c := range testkit.FieldCases(t) {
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
		env, name := model.FieldRules[1].ParseFlag(in)
		if string(env) != want[0] || name != want[1] {
			t.Errorf("%q: %q %q, want %q", in, env, name, want)
		}
	}
	if _, v := model.FieldRules[2].ParseFlag("default"); v != "" {
		t.Error("profile flag")
	}
}
