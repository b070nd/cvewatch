package ops

import (
	"fmt"
	"strings"
	"time"
)

const (
	clearMark = "-"
	clearDue  = "none"
)

const AssignHint = "empty keeps a value, " + clearMark + " clears it; due is YYYY-MM-DD"

type FieldType string

const (
	TypeString FieldType = "string"
	TypeBool   FieldType = "bool"
)

type Field struct {
	Name     string
	Type     FieldType
	Required bool
	Doc      string
	Example  string
}

// Command is one CLI spelling of an action: the words after cvewatch and the flags after the ID.
type Command struct{ Words, Flags string }

type ActionSpec struct {
	Name    string
	MCP     string
	Summary string
	CLI     []Command
	Fields  []Field
}

var (
	fID = Field{Name: "id", Type: TypeString, Required: true, Doc: "CVE or GHSA id", Example: "CVE-2026-1234"}

	fProject = Field{Name: "project", Type: TypeString, Required: true,
		Doc: "project name as in its config file", Example: "shop"}

	fEnv = Field{Name: "env", Type: TypeString,
		Doc: "an environment name such as local, dev or prod; omit for all of the project's environments", Example: "prod"}
)

var StatusAction = ActionSpec{
	Name: "status", MCP: "set_status",
	Summary: "Set the fix status (fixed, ignored, not_affected or open) of a vulnerability for a project, optionally one environment. Use fixed only after the fix is deployed there; not_affected needs a note giving the reason.",
	CLI: []Command{
		{Words: "fix", Flags: "-project P [-env E] [-note N]"},
		{Words: "ignore", Flags: "-project P [-env E] [-note N]"},
		{Words: "not-affected", Flags: "-project P [-env E] -note WHY"},
		{Words: "reopen", Flags: "-project P [-env E] [-note N]"},
	},
	Fields: []Field{fID, fProject, fEnv,
		{Name: "status", Type: TypeString, Required: true, Doc: "fixed, ignored, not_affected or open", Example: "fixed"},
		{Name: "note", Type: TypeString, Doc: "reason, ticket, merge request or version; required for not_affected", Example: "MR 12 deployed"}},
}

var AssignAction = ActionSpec{
	Name: "assign", MCP: "assign",
	Summary: "Set owner, due date or ticket for a vulnerability in a project, optionally one environment.",
	CLI:     []Command{{Words: "assign", Flags: "-project P [-env E] [-owner O] [-due YYYY-MM-DD] [-ticket T]"}},
	Fields: []Field{fID, fProject, fEnv,
		{Name: "owner", Type: TypeString, Doc: "who handles it; " + clearMark + " clears", Example: "alice"},
		{Name: "due", Type: TypeString, Doc: "deadline YYYY-MM-DD; " + clearDue + " clears", Example: "2026-12-01"},
		{Name: "ticket", Type: TypeString, Doc: "ticket or merge request link; " + clearMark + " clears", Example: "https://git.example/shop/-/merge_requests/12"}},
}

var AttachAction = ActionSpec{
	Name: "attach", MCP: "attach_evidence",
	Summary: "Attach a note and link (merge request, deployment, advisory) as evidence to a vulnerability in a project.",
	CLI:     []Command{{Words: "evidence add", Flags: "-project P [-env E] [-note N] [-url U]"}},
	Fields: []Field{fID, fProject, fEnv,
		{Name: "note", Type: TypeString, Doc: "what the evidence shows", Example: "deployed to prod on 2026-11-30"},
		{Name: "url", Type: TypeString, Doc: "advisory, merge request, change ticket or deployment record (http or https)", Example: "https://git.example/shop/-/merge_requests/12"}},
}

var PinAction = ActionSpec{
	Name: "pin", MCP: "pin",
	Summary: "Pin a vulnerability to the top of a project's lists, every environment, or take the pin off with off. Pins are shared and audited.",
	CLI:     []Command{{Words: "pin", Flags: "-project P [-off]"}},
	Fields: []Field{fID, fProject,
		{Name: "off", Type: TypeBool, Doc: "take the pin off instead of putting it on", Example: "true"}},
}

// ActionTable lists every write on a finding that people and agents can make.
var ActionTable = []ActionSpec{StatusAction, AssignAction, AttachAction, PinAction}

// Doc is the help of one field of the action, empty for a field it lacks.
func (a ActionSpec) Doc(field string) string {
	for _, f := range a.Fields {
		if f.Name == field {
			return f.Doc
		}
	}
	return ""
}

func (a ActionSpec) Schema() map[string]any {
	props, required := map[string]any{}, []any{}
	for _, f := range a.Fields {
		typ := "string"
		if f.Type == TypeBool {
			typ = "boolean"
		}
		props[f.Name] = map[string]any{"type": typ, "description": f.Doc, "examples": []any{f.Example}}
		if f.Required {
			required = append(required, f.Name)
		}
	}
	return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
}

// Edit is a value an assignment keeps (the zero Edit), clears or sets.
type Edit[T any] struct {
	state editState
	v     T
}

type editState uint8

const (
	keep editState = iota
	clear
	set
)

func Set[T any](v T) Edit[T] { return Edit[T]{state: set, v: v} }
func Clear[T any]() Edit[T]  { return Edit[T]{state: clear} }
func (e Edit[T]) Kept() bool { return e.state == keep }
func (e Edit[T]) Value() T   { return e.v }

func ParseOwner(s string) Edit[string] {
	switch v := strings.TrimPrefix(s, clearMark); {
	case s == "":
		return Edit[string]{}
	case v == "":
		return Clear[string]()
	default:
		return Set(v)
	}
}

func ParseTicket(s string) Edit[string] {
	switch s {
	case "":
		return Edit[string]{}
	case clearMark:
		return Clear[string]()
	}
	return Set(s)
}

func ParseDue(s string) (Edit[time.Time], error) {
	switch s {
	case "":
		return Edit[time.Time]{}, nil
	case clearDue, clearMark:
		return Clear[time.Time](), nil
	}
	d, err := time.Parse("2006-01-02", s)
	if err != nil {
		return Edit[time.Time]{}, fmt.Errorf("due must look like 2026-11-30: %w", err)
	}
	return Set(d), nil
}

// ParseAssignment reads the owner, due and ticket as people and agents type them; the caller adds the target.
func ParseAssignment(owner, due, ticket string) (Assignment, error) {
	d, err := ParseDue(due)
	if err != nil {
		return Assignment{}, err
	}
	return Assignment{Owner: ParseOwner(owner), Due: d, Ticket: ParseTicket(ticket)}, nil
}
