package projectfile

import (
	"strings"
	"testing"
)

func TestValidateRefusesABadHandWrittenOwner(t *testing.T) {
	src := "name: shop\nowner: " + strings.Repeat("a", 101) + "\nenvs: [prod]\nwhen@prod:\n  owner: " + strings.Repeat("b", 101) + "\n"
	fields := map[string]bool{}
	for _, i := range mustParse(t, src).Validate(nil) {
		if i.Level == "error" {
			fields[i.Field] = true
		}
	}
	if !fields["owner"] || !fields["when@prod.owner"] {
		t.Fatalf("error fields = %v", fields)
	}
}
