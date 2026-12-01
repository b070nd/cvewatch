package mcpserver

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const importDoc = "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"Scan\"}},\"results\":[" +
	"{\"ruleId\":\"a\",\"level\":\"error\",\"message\":{\"text\":\"bad a\"},\"partialFingerprints\":{\"h\":\"1\"}}," +
	"{\"ruleId\":\"b\",\"level\":\"note\",\"message\":{\"text\":\"bad b\"},\"partialFingerprints\":{\"h\":\"2\"}}]}]}"

func TestImportFindingsNeedsAllowWrite(t *testing.T) {
	if names := toolNames(t, connect(t, fixture(t), false)); strings.Contains(names, "import_findings") {
		t.Fatalf("import_findings must need allow-write: %s", names)
	}
	if names := toolNames(t, connect(t, fixture(t), true)); !strings.Contains(names, "import_findings") {
		t.Fatalf("-allow-write must list import_findings: %s", names)
	}
}

func TestImportFindingsTool(t *testing.T) {
	root := fixture(t)
	rw := connect(t, root, true)
	res, out := call(t, rw, "import_findings", map[string]any{"project": "shop", "sarif": importDoc})
	if res.IsError || !strings.Contains(out, "\"added\":2") || !strings.Contains(out, "\"added_ids\":[\"SARIF-SCAN-") {
		t.Fatalf("inline: %s", out)
	}

	file := filepath.Join(t.TempDir(), "scan.sarif")
	if err := os.WriteFile(file, []byte(importDoc), 0o644); err != nil {
		t.Fatal(err)
	}
	res, out = call(t, rw, "import_findings", map[string]any{"project": "shop", "env": "prod", "path": file})
	if res.IsError || !strings.Contains(out, "\"added\":0") || !strings.Contains(out, "\"unchanged\":2") {
		t.Fatalf("path: %s", out)
	}

	_, found := call(t, rw, "search_findings", map[string]any{"query": "SARIF"})
	if !strings.Contains(found, "bad a") {
		t.Fatalf("imported findings are searchable: %s", found)
	}
}

func TestImportFindingsToolRefuses(t *testing.T) {
	rw := connect(t, fixture(t), true)
	for name, args := range map[string]map[string]any{
		"no input":     {"project": "shop"},
		"both":         {"project": "shop", "sarif": importDoc, "path": "x.sarif"},
		"unknown":      {"project": "nope", "sarif": importDoc},
		"bad env":      {"project": "shop", "env": "qa", "sarif": importDoc},
		"not sarif":    {"project": "shop", "sarif": "hello"},
		"missing file": {"project": "shop", "path": filepath.Join(t.TempDir(), "none.sarif")},
	} {
		if res, _ := call(t, rw, "import_findings", args); !res.IsError {
			t.Errorf("%s must be refused", name)
		}
	}
}
