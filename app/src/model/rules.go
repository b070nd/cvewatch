package model

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// Env is set for a field of one environment's block.
type FieldProblem struct {
	Field string
	Env   Env
	Err   error
}

func (p Project) Problems() []FieldProblem {
	var out []FieldProblem
	add := func(field string, env Env, err error) {
		if err != nil {
			out = append(out, FieldProblem{field, env, err})
		}
	}
	add("vendor", "", VendorError(p.Vendor))
	add("owner", "", OwnerError(p.Owner))
	add("profile", "", ProfileError(p.Profile))
	add("update.every", "", EveryError(p.Update.Every))
	for _, env := range slices.SortedFunc(maps.Keys(p.Environments), EnvCompare) {
		add("owner", env, OwnerError(p.Environments[env].Owner))
	}
	return out
}

func VendorError(v string) error {
	if ValidVendor(v) {
		return nil
	}
	return fmt.Errorf("invalid vendor %q (use lowercase letters, digits, - and _, at most 63 characters)", v)
}

func OwnerError(s string) error {
	if ValidOwner(s) {
		return nil
	}
	return fmt.Errorf("invalid owner %q (one line, at most 100 characters)", s)
}

// ProfileError accepts the empty profile, which takes the global one.
func ProfileError(p Profile) error {
	if p.Valid() {
		return nil
	}
	var names []string
	for _, n := range Profiles() {
		names = append(names, string(n))
	}
	return fmt.Errorf("invalid profile %q (use %s)", p, strings.Join(names, ", "))
}

// EveryError accepts 0, which means the global interval.
func EveryError(d time.Duration) error {
	if d == 0 || d >= MinEvery {
		return nil
	}
	return fmt.Errorf("update.every %s is shorter than the minimum of %s", Span(d), Span(MinEvery))
}
