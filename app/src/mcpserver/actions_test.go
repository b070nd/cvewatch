package mcpserver

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/b070nd/cvewatch/app/src/ops"
)

func TestEveryFindingActionHasAnMCPTool(t *testing.T) {
	cs := connect(t, fixture(t), true)
	res, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	tools := map[string]*mcp.Tool{}
	for _, tl := range res.Tools {
		tools[tl.Name] = tl
	}
	listed := map[string]bool{}
	for _, a := range ops.ActionTable {
		listed[a.MCP] = true
		tl := tools[a.MCP]
		if tl == nil {
			t.Errorf("%s: no MCP tool %q", a.Name, a.MCP)
			continue
		}
		props := tl.InputSchema.(map[string]any)["properties"].(map[string]any)
		for _, f := range a.Fields {
			if p, _ := props[f.Name].(map[string]any); p == nil || p["description"] != f.Doc {
				t.Errorf("%s.%s: schema does not carry the table doc", a.MCP, f.Name)
			}
		}
	}
	for name, tl := range tools {
		props, _ := tl.InputSchema.(map[string]any)["properties"].(map[string]any)
		_, hasID := props["id"]
		_, hasProject := props["project"]
		if hasID && hasProject && !tl.Annotations.ReadOnlyHint && !listed[name] {
			t.Errorf("finding write tool %q is not in the action table", name)
		}
	}
}

func TestPinToolPinsAndUnpins(t *testing.T) {
	cs := connect(t, fixture(t), true)
	_, out := call(t, cs, "pin", map[string]any{"id": "CVE-2026-1", "project": "shop"})
	if !strings.Contains(out, `"updated":2`) {
		t.Fatalf("pin: %s", out)
	}
	_, out = call(t, cs, "list_findings", map[string]any{})
	if !strings.Contains(out, "pinned") {
		t.Fatalf("not pinned: %s", out)
	}
	_, out = call(t, cs, "pin", map[string]any{"id": "CVE-2026-1", "project": "shop", "off": true})
	if !strings.Contains(out, `"updated":2`) {
		t.Fatalf("unpin: %s", out)
	}
	if res, _ := call(t, cs, "pin", map[string]any{"id": "CVE-2026-1", "project": "nope"}); !res.IsError {
		t.Fatal("an unknown project must be refused")
	}
	ro := connect(t, fixture(t), false)
	if slices.Contains(strings.Split(toolNames(t, ro), ","), "pin") {
		t.Fatal("pin needs write access")
	}
}

func TestInputStructsMatchTheActionTable(t *testing.T) {
	ins := map[string]reflect.Type{
		"status": reflect.TypeFor[statusIn](), "assign": reflect.TypeFor[assignIn](),
		"attach": reflect.TypeFor[attachIn](), "pin": reflect.TypeFor[pinIn](),
	}
	for _, a := range ops.ActionTable {
		typ := ins[a.Name]
		if typ == nil {
			t.Errorf("%s: no input struct", a.Name)
			continue
		}
		if typ.NumField() != len(a.Fields) {
			t.Errorf("%s: %d struct fields for %d table fields", a.Name, typ.NumField(), len(a.Fields))
		}
		for _, f := range a.Fields {
			var sf *reflect.StructField
			for i := range typ.NumField() {
				if name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ","); name == f.Name {
					sf = &[]reflect.StructField{typ.Field(i)}[0]
				}
			}
			if sf == nil {
				t.Errorf("%s: no struct field for %q", a.Name, f.Name)
				continue
			}
			_, opts, _ := strings.Cut(sf.Tag.Get("json"), ",")
			if required := !strings.Contains(opts, "omitempty"); required != f.Required {
				t.Errorf("%s.%s: required is %v in the struct, %v in the table", a.Name, f.Name, required, f.Required)
			}
			want := reflect.String
			if f.Type == ops.TypeBool {
				want = reflect.Bool
			}
			if sf.Type.Kind() != want {
				t.Errorf("%s.%s: struct type %v, table type %s", a.Name, f.Name, sf.Type, f.Type)
			}
			if sf.Tag.Get("jsonschema") != "" {
				t.Errorf("%s.%s: the schema comes from the table, not a jsonschema tag", a.Name, f.Name)
			}
		}
	}
}
