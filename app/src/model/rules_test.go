package model

import (
	"strings"
	"testing"
	"time"
)

func TestProblemsNameEachBadField(t *testing.T) {
	p := Project{
		Vendor:       "Acme",
		Owner:        strings.Repeat("a", 101),
		Profile:      "loud",
		Update:       ProjectUpdate{Every: time.Minute},
		Environments: map[Env]EnvConfig{"prod": {Owner: "a\nb"}, "dev": {Owner: "ops"}},
	}
	var got []string
	for _, fp := range p.Problems() {
		got = append(got, fp.Field+"@"+string(fp.Env))
	}
	if want := "vendor@ owner@ profile@ update.every@ owner@prod"; strings.Join(got, " ") != want {
		t.Fatalf("problems = %v, want %s", got, want)
	}
	keys := ""
	for _, fp := range p.Problems() {
		keys += fp.Key() + " "
	}
	if keys != "vendor owner profile update.every when@prod.owner " {
		t.Fatalf("keys = %q", keys)
	}
	if ps := (Project{Vendor: "acme", Owner: "ops", Profile: "strict", Update: ProjectUpdate{Every: time.Hour}}).Problems(); len(ps) != 0 {
		t.Fatalf("a good project has problems: %+v", ps)
	}
}
