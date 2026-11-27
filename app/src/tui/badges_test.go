package tui

import (
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/b070nd/cvewatch/app/src/model"
	"github.com/b070nd/cvewatch/app/src/priority"
)

func TestBadgesFollowTheOrderOfCompare(t *testing.T) {
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	r := rand.New(rand.NewSource(7))
	if got := badges(priority.Facts{Pinned: now, Recent: true, KEV: &model.KEV{}}); got != "[PIN] [NEW] [KEV] " {
		t.Fatalf("an issue in every tier shows every badge: %q", got)
	}
	for range 100 {
		fs := make([]priority.Facts, 25)
		for i := range fs {
			f := priority.Facts{Severity: model.SevHigh, Recent: r.Intn(3) == 0, ProdOpen: r.Intn(2) == 0}
			if r.Intn(3) == 0 {
				f.KEV = &model.KEV{}
			}
			if r.Intn(4) == 0 {
				f.Pinned = now.Add(-time.Duration(1+r.Intn(3)) * time.Hour)
			}
			fs[i] = f
		}
		slices.SortStableFunc(fs, priority.Compare)
		prev := priority.TierPinned
		for _, f := range fs {
			first := priority.TierRest
			if b := badges(f); b != "" {
				first = f.Tier()
				if !strings.HasPrefix(b, tierBadge[first]) {
					t.Fatalf("badges %q must lead with the tier %d", b, first)
				}
			}
			if first < prev {
				t.Fatalf("tier %d listed after tier %d", first, prev)
			}
			prev = first
		}
	}
}
