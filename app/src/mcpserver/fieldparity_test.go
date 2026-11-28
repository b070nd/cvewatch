package mcpserver

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/b070nd/cvewatch/app/src/testkit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestMCPChangesGiveTheVerdictOfTheFieldRules(t *testing.T) {
	cs := connect(t, fixture(t), false)
	kinds := map[string]string{"vendor": "set_vendor", "owner": "set_owner", "profile": "set_profile", "update-every": "set_update"}
	keys := map[string]string{"vendor": "vendor", "owner": "owner", "profile": "profile", "update-every": "every"}
	for _, c := range testkit.FieldCases(t) {
		in := projectIn{Project: "shop", Changes: []opIn{{Kind: kinds[c.Field]}}}
		change := map[string]any{"kind": kinds[c.Field], keys[c.Field]: c.Value}
		raw, _ := json.Marshal(change)
		if err := json.Unmarshal(raw, &in.Changes[0]); err != nil {
			t.Fatal(err)
		}
		op := in.change(false).Ops[0]
		want := op.Check()
		if (want == nil) != (c.Err == "") || (want != nil && !strings.Contains(want.Error(), c.Err)) {
			t.Fatalf("mapping %s %q: %v, want %q", c.Field, c.Value, want, c.Err)
		}
		res, _ := call(t, cs, "preview_project_change", map[string]any{"project": "shop", "changes": []any{change}})
		if res.IsError != (c.Err != "") {
			t.Fatalf("tool %s %q: error=%v, want %q", c.Field, c.Value, res.IsError, c.Err)
		}
		if res.IsError && !strings.Contains(res.Content[0].(*mcp.TextContent).Text, want.Error()) {
			t.Fatalf("tool %s %q: %v, want %q", c.Field, c.Value, res.Content[0], want)
		}
	}
}

func TestMCPRefusesABadFieldBeforeItOpensTheProject(t *testing.T) {
	root := fixture(t)
	cs := connect(t, root, true)
	if err := os.WriteFile(filepath.Join(root, "config", "projects", "shop.yaml"), []byte("name: [\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"preview_project_change", "edit_project"} {
		res, _ := call(t, cs, tool, map[string]any{"project": "shop", "changes": []any{map[string]any{"kind": "set_vendor", "vendor": "Acme"}}})
		if !res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "invalid vendor") {
			t.Fatalf("%s: %+v", tool, res.Content)
		}
	}
}
