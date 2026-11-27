package main

import (
	"io"
	"log/slog"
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
			if !strings.Contains(usage, "  "+c.Words+" ID "+c.Flags) {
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
