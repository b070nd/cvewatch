package main

import (
	"testing"

	"github.com/b070nd/cvewatch/app/src/testkit"
)

func TestCLIFlagsGiveTheVerdictOfTheFieldRules(t *testing.T) {
	for _, c := range testkit.FieldCases(t) {
		e, got := parseProjectEdit([]string{"shop", "-" + c.Field, c.Value})
		var want error
		if len(e.ops) == 1 {
			want = e.ops[0].Check()
		} else {
			want = got
		}
		testkit.SameVerdict(t, "cli", c, got, want)
	}
}
