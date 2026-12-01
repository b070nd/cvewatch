package mcpserver

import (
	"context"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func exportText(t *testing.T, cs *mcp.ClientSession, args map[string]any) string {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "export_findings", Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError || len(res.Content) != 1 {
		t.Fatalf("result: %+v", res)
	}
	return res.Content[0].(*mcp.TextContent).Text
}

func TestExportFindings(t *testing.T) {
	cs := connect(t, fixture(t), false)
	tools, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, tl := range tools.Tools {
		if tl.Name != "export_findings" {
			continue
		}
		found = true
		if tl.Annotations == nil || !tl.Annotations.ReadOnlyHint {
			t.Error("export_findings must be read-only")
		}
		raw, _ := tl.InputSchema.(map[string]any)["properties"].(map[string]any)["format"].(map[string]any)["enum"].([]any)
		if len(raw) != 5 || raw[4] != "openvex" {
			t.Errorf("format enum = %v", raw)
		}
	}
	if !found {
		t.Fatal("export_findings is not registered")
	}

	vex := exportText(t, cs, map[string]any{"format": "openvex"})
	if !strings.Contains(vex, "https://openvex.dev/ns/v0.2.0") || !strings.Contains(vex, "pkg:generic/shop@prod") || !strings.Contains(vex, "CVE-2026-1") {
		t.Errorf("openvex: %s", vex)
	}
	if got := exportText(t, cs, map[string]any{"format": "openvex", "env": "prod"}); strings.Contains(got, "shop@dev") || !strings.Contains(got, "shop@prod") {
		t.Errorf("env filter: %s", got)
	}
	if got := exportText(t, cs, map[string]any{"format": "csv", "min_severity": "critical"}); strings.Contains(got, "CVE-2026-1") {
		t.Errorf("severity filter: %s", got)
	}
}

func TestExportFindingsSARIFHasLocationAndReasons(t *testing.T) {
	sarif := exportText(t, connect(t, fixture(t), false), map[string]any{"format": "sarif"})
	if !strings.Contains(sarif, "config/projects/shop.yaml") || !strings.Contains(sarif, `"startLine"`) || !strings.Contains(sarif, "Priority: ") {
		t.Errorf("sarif: %s", sarif)
	}
}

func TestExportFindingsRejectsAnUnknownFormat(t *testing.T) {
	cs := connect(t, fixture(t), false)
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "export_findings", Arguments: map[string]any{"format": "xml"}})
	if err == nil && !res.IsError {
		t.Fatal("an unknown format must fail")
	}
}
