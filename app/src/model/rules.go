package model

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

type FieldRule struct {
	Field    string // the key in the project file
	Op       string // kind of the op that sets it
	Check    func(value string) error
	Value    func(Project) string
	EnvValue func(EnvConfig) string // set where an environment block may hold the field too
	Flag     func(string) (Env, string)
}

var FieldRules = []FieldRule{
	{Field: "vendor", Op: "set_vendor", Check: VendorError, Value: func(p Project) string { return p.Vendor }},
	{Field: "owner", Op: "set_owner", Check: OwnerError, Value: func(p Project) string { return p.Owner },
		EnvValue: func(e EnvConfig) string { return e.Owner }, Flag: ownerFlag},
	{Field: "profile", Op: "set_profile", Check: ProfileError, Value: func(p Project) string { return string(p.Profile) },
		Flag: func(v string) (Env, string) {
			if v == "default" {
				v = ""
			}
			return "", v
		}},
	{Field: "update.every", Op: "set_update", Check: EveryError, Value: func(p Project) string {
		if p.Update.Every == 0 {
			return ""
		}
		return Span(p.Update.Every)
	}},
}

func RuleOfOp(kind string) (FieldRule, bool) {
	for _, r := range FieldRules {
		if r.Op == kind {
			return r, true
		}
	}
	return FieldRule{}, false
}

// ParseFlag reads the command-line form of the field; most fields are the text as given.
func (r FieldRule) ParseFlag(v string) (Env, string) {
	if r.Flag == nil {
		return "", v
	}
	return r.Flag(v)
}

// a prefix that is no environment name belongs to the owner
func ownerFlag(v string) (Env, string) {
	if env, name, ok := strings.Cut(v, "="); ok && Env(env).Valid() {
		return Env(env), name
	}
	return "", v
}

// Env is set for a field of one environment's block.
type FieldProblem struct {
	Field string
	Env   Env
	Old   bool // the env block is under the old environments: key
	Err   error
}

// Key is how the problem is named in a project file: owner, or when@prod.owner.
func (fp FieldProblem) Key() string {
	if fp.Env == "" {
		return fp.Field
	}
	return fp.Where() + "." + fp.Field
}

// Where is the block of the environment, empty for a field of the whole project.
func (fp FieldProblem) Where() string {
	switch {
	case fp.Env == "":
		return ""
	case fp.Old:
		return "environments." + string(fp.Env)
	}
	return WhenPrefix + string(fp.Env)
}

func (p Project) Problems() []FieldProblem {
	var out []FieldProblem
	for _, r := range FieldRules {
		if err := r.Check(r.Value(p)); err != nil {
			out = append(out, FieldProblem{Field: r.Field, Err: err})
		}
	}
	for _, env := range slices.SortedFunc(maps.Keys(p.Environments), EnvCompare) {
		ec := p.Environments[env]
		for _, r := range FieldRules {
			if r.EnvValue == nil {
				continue
			}
			if err := r.Check(r.EnvValue(ec)); err != nil {
				out = append(out, FieldProblem{Field: r.Field, Env: env, Old: ec.Old, Err: err})
			}
		}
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

// the empty profile takes the global one
func ProfileError(s string) error {
	if Profile(s).Valid() {
		return nil
	}
	var names []string
	for _, n := range Profiles() {
		names = append(names, string(n))
	}
	return fmt.Errorf("invalid profile %q (use %s)", s, strings.Join(names, ", "))
}

// empty and default mean the global interval
func EveryError(text string) error {
	if text == "" || text == "default" {
		return nil
	}
	_, err := ParseEvery(text)
	return err
}

// ParseEvery reads a period of the update block: a duration such as 30m or 1h,
// or whole days such as 2d. It must be at least MinEvery.
func ParseEvery(text string) (time.Duration, error) {
	text = strings.TrimSpace(text)
	var d time.Duration
	var err error
	if days, ok := strings.CutSuffix(text, "d"); ok {
		var n int
		if n, err = strconv.Atoi(days); err == nil {
			d = time.Duration(n) * 24 * time.Hour
		}
	} else {
		d, err = time.ParseDuration(text)
	}
	switch {
	case err != nil:
		return 0, fmt.Errorf("every must look like 30m, 1h or 2d: %w", err)
	case d < MinEvery:
		return 0, fmt.Errorf("every must be at least %s, not %s", Span(MinEvery), text)
	}
	return d, nil
}
