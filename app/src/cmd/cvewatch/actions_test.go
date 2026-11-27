package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/b070nd/cvewatch/app/src/ops"
	"github.com/b070nd/cvewatch/app/src/query"
)

func TestEveryFindingActionHasACLICommand(t *testing.T) {
	root := fixtureRoot(t)
	listed := map[string]bool{}
	for _, a := range ops.ActionTable {
		for _, c := range a.CLI {
			listed[strings.Fields(c.Words)[0]] = true
			if !strings.Contains(strings.Join(strings.Fields(usage), " "), c.Words+" ID "+c.Flags) {
				t.Errorf("usage lacks %q", c.Words)
			}
			args := append(strings.Fields(c.Words), "CVE-2026-1", "-bogus")
			_, err := capture(t, func() error { return dispatch(t.Context(), root, slog.New(slog.NewTextHandler(io.Discard, nil)), args) })
			if err == nil || strings.Contains(err.Error(), "unknown command") {
				t.Errorf("%s: no CLI command (%v)", c.Words, err)
			}
		}
	}
	for _, line := range strings.Split(usage, "\n") {
		if strings.Contains(line, " ID -project P") && !listed[strings.Fields(line)[0]] {
			t.Errorf("usage command not in the action table: %s", line)
		}
	}
}

func TestPinCommandPinsAndUnpins(t *testing.T) {
	root := fixtureRoot(t)
	out, err := run(t, root, func(s *ops.Session) error { return pin(s, []string{"CVE-2026-1", "-project", "shop"}) })
	if err != nil || !strings.Contains(out, "pinned") {
		t.Fatalf("pin: %v %q", err, out)
	}
	pinned := func() bool {
		var p bool
		run(t, root, func(s *ops.Session) error {
			list, err := s.List(query.Filter{Project: "shop"})
			p = err == nil && len(list) > 0 && !list[0].Pinned.IsZero()
			return err
		})
		return p
	}
	if !pinned() {
		t.Fatal("the finding is not pinned")
	}
	out, err = run(t, root, func(s *ops.Session) error { return pin(s, []string{"CVE-2026-1", "-project", "shop", "-off"}) })
	if err != nil || !strings.Contains(out, "unpinned") || pinned() {
		t.Fatalf("unpin: %v %q", err, out)
	}
	if _, err = run(t, root, func(s *ops.Session) error { return pin(s, []string{"CVE-2026-1"}) }); err == nil {
		t.Fatal("a pin needs a project")
	}
}

func TestWritesWhoseReportFailsWarnOnStderrAndSucceed(t *testing.T) {
	for _, args := range [][]string{
		{"fix", "CVE-2026-1", "-project", "shop"},
		{"ignore", "CVE-2026-1", "-project", "shop"},
		{"not-affected", "CVE-2026-1", "-project", "shop", "-note", "unused"},
		{"reopen", "CVE-2026-1", "-project", "shop"},
		{"assign", "CVE-2026-1", "-project", "shop", "-owner", "bob"},
		{"evidence", "add", "CVE-2026-1", "-project", "shop", "-note", "n"},
		{"pin", "CVE-2026-1", "-project", "shop"},
	} {
		root := fixtureRoot(t)
		if err := os.WriteFile(filepath.Join(root, "..", "alerts"), nil, 0o600); err != nil { // the reports dir cannot be made
			t.Fatal(err)
		}
		old := os.Stderr
		r, w, _ := os.Pipe()
		os.Stderr = w
		done := make(chan string)
		go func() { b, _ := io.ReadAll(r); done <- string(b) }()
		_, err := capture(t, func() error {
			return dispatch(t.Context(), root, slog.New(slog.NewTextHandler(io.Discard, nil)), args)
		})
		os.Stderr = old
		w.Close()
		if msg := <-done; err != nil || !strings.HasPrefix(msg, "warning: ") {
			t.Errorf("%v: want exit 0 and a warning on stderr, got err=%v stderr=%q", args, err, msg)
		}
	}
}
