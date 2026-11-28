package tui

import (
	"testing"

	"github.com/b070nd/cvewatch/app/src/testkit"
)

func TestTUIPromptsGiveTheVerdictOfTheFieldRules(t *testing.T) {
	for _, c := range testkit.FieldCases(t) {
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
		testkit.SameVerdict(t, "tui", c, got, want)
	}
}
