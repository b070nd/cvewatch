package ops

import (
	"fmt"
	"strings"
)

// The values that clear a field of an assignment. "-" also clears the due date.
const (
	ClearMark = "-"
	ClearDue  = "none"
)

// Field is one input of a finding action. Name is the MCP property and the
// CLI flag; Type is string or bool.
type Field struct {
	Name, Type string
	Required   bool
	Doc        string
	Example    string
}

// Command is one CLI spelling of an action: the words after cvewatch, the
// flags after the ID, and the usage summary.
type Command struct{ Words, Flags, Summary string }

// ActionSpec describes one write on a finding. The CLI usage text and flags,
// the MCP tool and its schema, and the TUI hints are all built from
// ActionTable, so a new action is one row here plus its case in Session.
type ActionSpec struct {
	Name   string
	MCP    string // the MCP tool name
	CLI    []Command
	Fields []Field
}

const (
	docProject = "project name as in its config file"
	docEnv     = "an environment name such as local, dev or prod; omit for all of the project's environments"
)

var (
	fID      = Field{"id", "string", true, "CVE or GHSA id", "CVE-2026-1234"}
	fProject = Field{"project", "string", true, docProject, "shop"}
	fEnv     = Field{"env", "string", false, docEnv, "prod"}
)

// ActionTable lists every write on a finding that people and agents can make.
var ActionTable = []ActionSpec{
	{
		Name: "status", MCP: "set_status",
		CLI: []Command{
			{"fix", "-project P [-env E] [-note N]", "mark a fix as applied"},
			{"ignore", "-project P [-env E] [-note N]", "accepted or not applicable"},
			{"not-affected", "-project P [-env E] -note WHY", "assert it does not apply here (reason required)"},
			{"reopen", "-project P [-env E] [-note N]", "put a finding back to open"},
		},
		Fields: []Field{fID, fProject, fEnv,
			{"status", "string", true, "fixed, ignored, not_affected or open", "fixed"},
			{"note", "string", false, "reason, ticket, merge request or version; required for not_affected", "MR 12 deployed"}},
	},
	{
		Name: "assign", MCP: "assign",
		CLI: []Command{{"assign", "-project P [-env E] [-owner O] [-due YYYY-MM-DD] [-ticket T]", fmt.Sprintf("owner, deadline, ticket (%q clears)", ClearMark)}},
		Fields: []Field{fID, fProject, fEnv,
			{"owner", "string", false, "who handles it; " + ClearMark + " clears", "alice"},
			{"due", "string", false, "deadline YYYY-MM-DD; " + ClearDue + " clears", "2026-12-01"},
			{"ticket", "string", false, "ticket or merge request link; " + ClearMark + " clears", "https://git.example/shop/-/merge_requests/12"}},
	},
	{
		Name: "attach", MCP: "attach_evidence",
		CLI: []Command{{"evidence add", "-project P [-env E] [-note N] [-url U]", "attach a note and link as evidence"}},
		Fields: []Field{fID, fProject, fEnv,
			{"note", "string", false, "what the evidence shows", "deployed to prod on 2026-11-30"},
			{"url", "string", false, "advisory, merge request, change ticket or deployment record (http or https)", "https://git.example/shop/-/merge_requests/12"}},
	},
	{
		Name: "pin", MCP: "pin",
		CLI: []Command{{"pin", "-project P [-off]", "pin it to the top of the project's lists; -off takes the pin off"}},
		Fields: []Field{fID, fProject,
			{"off", "bool", false, "take the pin off instead of putting it on", "true"}},
	},
}

// Action returns the table row with this name.
func Action(name string) ActionSpec {
	for _, a := range ActionTable {
		if a.Name == name {
			return a
		}
	}
	panic("no finding action " + name)
}

// Doc is the help of one field of the action; it panics on a name the action lacks.
func (a ActionSpec) Doc(field string) string {
	for _, f := range a.Fields {
		if f.Name == field {
			return f.Doc
		}
	}
	panic("no field " + field + " in action " + a.Name)
}

// Schema is the MCP input schema of the action.
func (a ActionSpec) Schema() map[string]any {
	props, required := map[string]any{}, []any{}
	for _, f := range a.Fields {
		typ := "string"
		if f.Type == "bool" {
			typ = "boolean"
		}
		props[f.Name] = map[string]any{"type": typ, "description": f.Doc, "examples": []any{f.Example}}
		if f.Required {
			required = append(required, f.Name)
		}
	}
	return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
}

// ActionUsage is the usage-text lines of every CLI command of the table.
func ActionUsage() string {
	var b strings.Builder
	for _, a := range ActionTable {
		for _, c := range a.CLI {
			line := fmt.Sprintf("  %s ID %s", c.Words, c.Flags)
			if pad := 45 - len(line); pad > 3 {
				line += strings.Repeat(" ", pad)
			} else {
				line += "   "
			}
			b.WriteString(line + c.Summary + "\n")
		}
	}
	return strings.TrimRight(b.String(), "\n")
}
