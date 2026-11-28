package mcpserver

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAWriteWhoseReportFailsSucceedsWithAWarning(t *testing.T) {
	root := fixture(t)
	if err := os.WriteFile(filepath.Join(root, "..", "alerts"), nil, 0o600); err != nil { // the reports dir cannot be made
		t.Fatal(err)
	}
	cs := connect(t, root, true)
	res, out := call(t, cs, "set_status", map[string]any{"id": "CVE-2026-1", "project": "shop", "status": "fixed"})
	if res.IsError || !strings.Contains(out, `"updated":2`) || !strings.Contains(out, `"warning":`) {
		t.Fatalf("want saved with a warning, got %s", out)
	}
}
