package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/b070nd/cvewatch/app/src/findingsimport"
	"github.com/b070nd/cvewatch/app/src/model"
	"github.com/b070nd/cvewatch/app/src/ops"
)

func writeSarif(t *testing.T, results ...string) string {
	t.Helper()
	doc := "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"Scan\"}},\"results\":[" + strings.Join(results, ",") + "]}]}"
	path := filepath.Join(t.TempDir(), "scan.sarif")
	if err := os.WriteFile(path, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

const (
	sarifA = "{\"ruleId\":\"a\",\"level\":\"error\",\"message\":{\"text\":\"bad a\"},\"partialFingerprints\":{\"h\":\"1\"}}"
	sarifB = "{\"ruleId\":\"b\",\"level\":\"note\",\"message\":{\"text\":\"bad b\"},\"partialFingerprints\":{\"h\":\"2\"}}"
)

func TestImportFindingsCommand(t *testing.T) {
	root := fixtureRoot(t)
	file := writeSarif(t, sarifA, sarifB)
	out, err := run(t, root, func(s *ops.Session) error { return importCmd(s, []string{"-project", "shop", file}) })
	if err != nil || !strings.Contains(out, "added 2, unchanged 0, reopened 0, closed 0") {
		t.Fatalf("import: %v %q", err, out)
	}
	out, err = run(t, root, func(s *ops.Session) error { return importCmd(s, []string{file, "-project", "shop", "-env", "dev"}) })
	if err != nil || !strings.Contains(out, "added 0, unchanged 2") {
		t.Fatalf("the file may come first: %v %q", err, out)
	}
	count := func() (n int) {
		run(t, root, func(s *ops.Session) error {
			for _, f := range s.Ledger.Findings() {
				if findingsimport.Is(s.Ledger.Vuln(f.VulnID)) && f.Status == model.StatusOpen {
					n++
				}
			}
			return nil
		})
		return n
	}
	if n := count(); n != 4 {
		t.Fatalf("2 results in the 2 envs of shop, got %d open", n)
	}
	out, err = run(t, root, func(s *ops.Session) error { return importCmd(s, []string{"-project", "shop", writeSarif(t, sarifA)}) })
	if err != nil || !strings.Contains(out, "unchanged 1, reopened 0, closed 1") {
		t.Fatalf("re-import: %v %q", err, out)
	}
	if n := count(); n != 2 {
		t.Fatalf("the absent result closes in every env, got %d open", n)
	}
}

func TestImportFindingsCommandRefuses(t *testing.T) {
	root := fixtureRoot(t)
	file := writeSarif(t, sarifA)
	for name, args := range map[string][]string{
		"no file":    {"-project", "shop"},
		"no project": {file},
		"unknown":    {"-project", "nope", file},
		"bad env":    {"-project", "shop", "-env", "qa", file},
		"missing":    {"-project", "shop", filepath.Join(t.TempDir(), "none.sarif")},
		"two files":  {"-project", "shop", file, file},
	} {
		if _, err := run(t, root, func(s *ops.Session) error { return importCmd(s, args) }); err == nil {
			t.Errorf("%s must be refused", name)
		}
	}
	args := []string{"import-findings", "-project", "shop", writeSarif(t, sarifB)}
	if out, err := capture(t, func() error { return dispatch(t.Context(), root, slog.New(slog.NewTextHandler(io.Discard, nil)), args) }); err != nil || !strings.Contains(out, "added 1") {
		t.Errorf("dispatch: %v %q", err, out)
	}
}
