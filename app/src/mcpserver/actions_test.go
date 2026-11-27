package mcpserver

import (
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
