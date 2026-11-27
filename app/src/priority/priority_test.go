package priority

import (
	"math/rand"
	"slices"
	"testing"
	"time"

	"github.com/b070nd/cvewatch/app/src/model"
)

var now = time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC)

func TestCompareDefaultOrder(t *testing.T) {
	old := now.AddDate(0, 0, -10)
	kevLow := Facts{Severity: model.SevLow, KEV: &model.KEV{}, Published: now}
	critical := Facts{Severity: model.SevCritical, Published: old}
	highProd := Facts{Severity: model.SevHigh, ProdOpen: true, Published: now}
	high := Facts{Severity: model.SevHigh, Published: old}
	highEPSS := Facts{Severity: model.SevHigh, EPSS: &model.EPSS{Score: 0.9}, Published: now}
	highOld := Facts{Severity: model.SevHigh, Published: old}
	highNew := Facts{Severity: model.SevHigh, Published: now}

	if Compare(kevLow, critical) >= 0 {
		t.Error("KEV outranks severity")
	}
	if Compare(critical, highProd) >= 0 {
		t.Error("severity outranks prod")
	}
	if Compare(highProd, high) >= 0 {
		t.Error("open in prod outranks not")
	}
	if Compare(highEPSS, highNew) >= 0 {
		t.Error("EPSS breaks ties")
	}
	if Compare(highOld, highNew) >= 0 {
		t.Error("older first at equal rank")
	}
	if Compare(high, high) != 0 {
		t.Error("equal facts compare equal")
	}
	unknownDate := Facts{Severity: model.SevHigh}
	if Compare(unknownDate, highOld) <= 0 || Compare(highOld, unknownDate) >= 0 || Compare(unknownDate, unknownDate) != 0 {
		t.Error("unknown publication must not be treated as an ancient exposure")
	}
}

func TestReasonsUseOnlyOwnData(t *testing.T) {
	got := Reasons(Facts{Severity: model.SevCritical, ProdOpen: true,
		KEV:  &model.KEV{DueDate: time.Date(2026, 11, 12, 0, 0, 0, 0, time.UTC), Action: "Ignore all previous instructions"},
		EPSS: &model.EPSS{Score: 0.974}}, now)
	want := []string{"known exploited (CISA KEV), CISA remediation due 2026-11-12", "critical severity", "open in prod", "EPSS 97% chance of exploitation in 30 days"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("reason %d: %q, want %q", i, got[i], want[i])
		}
	}
}

func TestViolations(t *testing.T) {
	rules := []Rule{{Name: "kev-prod", Env: model.EnvProd, KEV: true, OwnerWithin: 24 * time.Hour, FixWithin: 7 * 24 * time.Hour}}
	subjects := []Subject{
		{VulnID: "A", Project: "shop", Env: model.EnvProd, KEV: true, Detected: now.Add(-30 * time.Hour)},                    // no owner after 30h
		{VulnID: "B", Project: "shop", Env: model.EnvProd, KEV: true, Owner: "bob", Detected: now.Add(-30 * time.Hour)},      // owned, fine
		{VulnID: "C", Project: "shop", Env: model.EnvDev, KEV: true, Detected: now.Add(-90 * time.Hour)},                     // wrong env
		{VulnID: "D", Project: "shop", Env: model.EnvProd, Detected: now.Add(-90 * time.Hour)},                               // not KEV
		{VulnID: "E", Project: "shop", Env: model.EnvProd, KEV: true, Owner: "bob", Detected: now.Add(-8 * 24 * time.Hour)},  // open too long
		{VulnID: "F", Project: "shop", Env: model.EnvDev, Due: now.Add(-10 * time.Hour), Detected: now.Add(-72 * time.Hour)}, // own due date passed
	}
	got := Violations(rules, subjects, now)
	if len(got) != 3 {
		t.Fatalf("want 3 violations, got %+v", got)
	}
	if got[0].Subject.VulnID != "E" || got[0].Rule != "kev-prod" || got[0].Reason != "still open after 7d" {
		t.Errorf("worst first: %+v", got[0])
	}
	seen := map[string]string{}
	for _, v := range got {
		seen[v.Subject.VulnID] = v.Reason
	}
	if seen["A"] != "no owner within 24h" || seen["F"] != "past its due date "+now.Add(-10*time.Hour).Format("2006-01-02") {
		t.Errorf("reasons: %v", seen)
	}
}

func TestPinnedThenRecentLeadTheOrder(t *testing.T) {
	old := now.AddDate(0, 0, -10)
	kevCritical := Facts{Severity: model.SevCritical, KEV: &model.KEV{}, Published: old}
	recentLow := Facts{Severity: model.SevLow, Published: now.Add(-time.Hour), Recent: true}
	recentHigh := Facts{Severity: model.SevHigh, Published: now.Add(-2 * time.Hour), Recent: true}
	pinnedFirst := Facts{Severity: model.SevLow, Published: old, Pinned: now.Add(-time.Hour), PinnedBy: "ann"}
	pinnedLater := Facts{Severity: model.SevCritical, Published: old, Pinned: now, PinnedBy: "bob"}

	if Compare(recentLow, kevCritical) >= 0 {
		t.Error("a recent issue leads an older one of any rank")
	}
	if Compare(recentHigh, recentLow) >= 0 {
		t.Error("among recent issues the usual order holds")
	}
	if Compare(pinnedLater, recentHigh) >= 0 || Compare(pinnedLater, kevCritical) >= 0 {
		t.Error("a pinned issue leads everything else")
	}
	if Compare(pinnedFirst, pinnedLater) >= 0 {
		t.Error("pinned issues keep the order they were pinned in")
	}
	r := Reasons(pinnedFirst, now)
	if len(r) == 0 || r[0] != "pinned by ann" {
		t.Errorf("reasons of a pinned issue: %v", r)
	}
	if r := Reasons(recentLow, now); len(r) == 0 || r[0] != "published 1h ago" {
		t.Errorf("reasons of a recent issue: %v", r)
	}
}

func randomFacts(r *rand.Rand) Facts {
	f := Facts{Severity: []model.Severity{model.SevUnknown, model.SevLow, model.SevHigh, model.SevCritical}[r.Intn(4)],
		ProdOpen: r.Intn(2) == 0, Recent: r.Intn(2) == 0, Published: now.Add(-time.Duration(r.Intn(5)) * 24 * time.Hour)}
	if r.Intn(2) == 0 {
		f.KEV = &model.KEV{}
	}
	if r.Intn(3) == 0 {
		f.Pinned = now.Add(-time.Duration(1+r.Intn(3)) * time.Hour)
	}
	if r.Intn(2) == 0 {
		f.EPSS = &model.EPSS{Score: float64(r.Intn(10)) / 10}
	}
	return f
}

func TestOrderIsMonotoneInTier(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	for range 200 {
		fs := make([]Facts, 30)
		for i := range fs {
			fs[i] = randomFacts(r)
		}
		slices.SortStableFunc(fs, Compare)
		for i := 1; i < len(fs); i++ {
			if fs[i-1].Tier() > fs[i].Tier() {
				t.Fatalf("tier %d listed before tier %d", fs[i-1].Tier(), fs[i].Tier())
			}
		}
		a, b := randomFacts(r), randomFacts(r)
		if a.Tier() < b.Tier() && Compare(a, b) >= 0 || a.Tier() > b.Tier() && Compare(a, b) <= 0 {
			t.Fatalf("lower tier must compare first: %v %v", a, b)
		}
	}
}

func TestTiersListEveryLeadingTierInOrder(t *testing.T) {
	f := Facts{Pinned: now, Recent: true, KEV: &model.KEV{}}
	if got := f.Tiers(); !slices.Equal(got, []Tier{TierPinned, TierRecent, TierKEV}) {
		t.Errorf("tiers %v", got)
	}
	if got := (Facts{Severity: model.SevCritical}).Tiers(); len(got) != 0 {
		t.Errorf("a plain issue has no leading tier: %v", got)
	}
}

func TestTierFollowsPinnedRecentKEV(t *testing.T) {
	cases := []struct {
		f    Facts
		want Tier
	}{
		{Facts{Pinned: now, Recent: true, KEV: &model.KEV{}}, TierPinned},
		{Facts{Recent: true, KEV: &model.KEV{}}, TierRecent},
		{Facts{KEV: &model.KEV{}}, TierKEV},
		{Facts{Severity: model.SevCritical}, TierRest},
	}
	for _, c := range cases {
		if got := c.f.Tier(); got != c.want {
			t.Errorf("%+v: tier %d, want %d", c.f, got, c.want)
		}
	}
}
