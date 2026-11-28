package query

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/b070nd/cvewatch/app/src/ledger"
	"github.com/b070nd/cvewatch/app/src/model"
)

var (
	day = time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	now = day.AddDate(0, 0, 3).Add(5 * time.Hour)
)

func seed() *ledger.Ledger {
	l := ledger.New(ledger.State{})
	add := func(id string, sev model.Severity, first time.Time, aliases ...string) *model.Vulnerability {
		v := l.Create(model.Item{Title: id + " title", URL: "https://a.test/" + id, IDs: append([]string{id}, aliases...),
			Severity: sev, Published: first, SourceID: "feed", SourceType: "rss"}, first, []string{"php"})
		v.Aliases = aliases // established identities in this read-model fixture, not inferred from RSS
		return v
	}
	add("LOW", model.SevLow, day)
	crit := add("CRIT", model.SevCritical, day, "GHSA-AAAA-BBBB-CCCC")
	add("OLD", model.SevHigh, day)
	add("NEW", model.SevHigh, day.AddDate(0, 0, 1))

	// Articles arrive out of order; the collection must come back oldest first.
	crit.Refs = []model.Ref{
		{Source: "hn", Kind: model.RefArticle, URL: "https://late.test", Title: "late", Published: day.Add(48 * time.Hour)},
		{Source: "nvd", Kind: model.RefAdvisory, URL: "https://nvd.test"},
		{Source: "rss", Kind: model.RefArticle, URL: "https://early.test", Title: "early", Published: day.Add(time.Hour)},
		{Source: "rss", Kind: model.RefArticle, URL: "https://undated.test", Title: "undated"},
	}
	crit.Fixes = []model.Fix{{Kind: model.FixVersion, Detail: "8.2.30", Source: "ghsa", Official: true}}

	for _, f := range []model.Finding{
		{VulnID: "LOW", Project: "shop", Env: model.EnvProd},
		{VulnID: "NEW", Project: "shop", Env: model.EnvProd},
		{VulnID: "OLD", Project: "shop", Env: model.EnvDev, Status: model.StatusFixed},
		{VulnID: "OLD", Project: "shop", Env: model.EnvProd},
		{VulnID: "CRIT", Project: "mw", Env: model.EnvProd, Applies: model.AppAffected},
		{VulnID: "CRIT", Project: "mw", Env: model.EnvDev, Applies: model.AppNotAffected},
	} {
		if f.Status == "" {
			f.Status = model.StatusOpen
		}
		l.AddFinding(f)
	}
	return ledger.New(l.State())
}

func ids(is []Issue) string {
	var out []string
	for _, i := range is {
		out = append(out, i.ID)
	}
	return strings.Join(out, ",")
}

func TestUnknownPublicationHasNoInventedAge(t *testing.T) {
	i := issue(&model.Vulnerability{ID: "CVE-2026-1001"}, now)
	if !i.Published.IsZero() || i.Age != "" || i.AgeHours != 0 {
		t.Fatalf("unknown publication acquired an age: %+v", i)
	}
}

func TestOpenOrdersFiltersAndHidesUnaffected(t *testing.T) {
	l := seed()
	if got := ids(Open(l, Filter{}, now)); got != "CRIT,OLD,NEW,LOW" { // severity desc, older first inside one
		t.Fatalf("order: %s", got)
	}
	crit := Open(l, Filter{}, now)[0]
	if len(crit.Targets) != 1 || crit.Targets[0].Env != model.EnvProd || crit.Applies != model.AppAffected {
		t.Fatalf("unaffected target must be hidden: %+v", crit.Targets)
	}
	if all := Open(l, Filter{All: true}, now)[0]; len(all.Targets) != 2 {
		t.Fatalf("All must include unaffected targets: %+v", all.Targets)
	}
	if got := ids(Open(l, Filter{Min: model.SevHigh}, now)); got != "CRIT,OLD,NEW" {
		t.Fatalf("min: %s", got)
	}
	if got := ids(Open(l, Filter{Projects: []string{"mw"}}, now)); got != "CRIT" {
		t.Fatalf("access filter: %s", got)
	}
}

func TestArticlesChronologicalWithCountAgeAndFix(t *testing.T) {
	is, err := One(seed(), "ghsa-aaaa-bbbb-cccc", Filter{}, now)
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, a := range is.Untrusted.Articles {
		order = append(order, a.Title)
	}
	if strings.Join(order, ",") != "early,late,undated" || is.ArticleCount != 3 {
		t.Fatalf("articles must be oldest first, advisories excluded: %v count=%d", order, is.ArticleCount)
	}
	if is.Age != "3d 5h" || is.AgeHours != 77 {
		t.Fatalf("age: %q %d", is.Age, is.AgeHours)
	}
	if !is.Fix.Available || !is.Fix.Official || len(is.Untrusted.Fixes) != 1 {
		t.Fatalf("fix: %+v", is.Fix)
	}
	if _, err := One(seed(), "CRIT", Filter{Projects: []string{"shop"}}, now); err == nil {
		t.Fatal("a project outside the caller's access must look unknown")
	}
}

func TestAgeFormats(t *testing.T) {
	cases := map[time.Duration]string{
		12 * time.Minute: "12m", 5 * time.Hour: "5h", 52 * time.Hour: "2d 4h",
		21 * 24 * time.Hour: "3w", 200 * 24 * time.Hour: "6mo",
	}
	for d, want := range cases {
		if got := Age(now.Add(-d), now); got != want {
			t.Errorf("%v: got %q want %q", d, got, want)
		}
	}
	if Age(time.Time{}, now) != "" || Age(now.Add(time.Hour), now) != "" {
		t.Error("zero and future times must give an empty age")
	}
}

func TestClipKeepsRunesAndDropsEscapes(t *testing.T) {
	if got := Clip("ééééé ééééé", 7); got != "ééééé…" {
		t.Fatal(got)
	}
	if got := Clip("a\x1b[31mb‮c", 20); got != "a[31mbc" {
		t.Fatalf("got %q", got)
	}
}

func TestAnyStatusListsFixedFindingsAndDefaultHidesThem(t *testing.T) {
	l := seed()
	l.Create(model.Item{Title: "DONE title", URL: "https://a.test/DONE", IDs: []string{"DONE"}, Severity: model.SevHigh, Published: day, SourceID: "feed", SourceType: "rss"}, day, []string{"php"})
	l.AddFinding(model.Finding{VulnID: "DONE", Project: "shop", Env: model.EnvProd, Status: model.StatusFixed})

	if got := ids(Open(l, Filter{}, now)); strings.Contains(got, "DONE") {
		t.Fatalf("a fixed-only issue must stay hidden by default: %s", got)
	}
	byID := map[string]Issue{}
	for _, is := range Open(l, Filter{AnyStatus: true}, now) {
		byID[is.ID] = is
	}
	done, ok := byID["DONE"]
	if !ok || len(done.Targets) != 1 || done.Targets[0].Status != model.StatusFixed || done.ProdOpen {
		t.Fatalf("fixed-only issue: %+v", done)
	}
	old := byID["OLD"]
	if len(old.Targets) != 2 || old.Targets[0].Env != model.EnvDev || old.Targets[1].Env != model.EnvProd || !old.ProdOpen {
		t.Fatalf("every finding once, sorted by project and environment: %+v", old.Targets)
	}
	if both := Open(l, Filter{AnyStatus: true, Closed: true}, now); len(both) != 5 {
		t.Fatalf("Closed must not add duplicates: %s", ids(both))
	} else {
		for _, is := range both {
			if is.ID == "OLD" && len(is.Targets) != 2 {
				t.Fatalf("duplicated targets: %+v", is.Targets)
			}
		}
	}
	if got := Open(l, Filter{AnyStatus: true, Env: model.EnvDev}, now); ids(got) != "OLD" {
		t.Fatalf("other filters still apply: %s", ids(got))
	}
}

func TestEnvironmentsOfAnyNameSortAndProdOpen(t *testing.T) {
	l := ledger.New(ledger.State{})
	l.Create(model.Item{Title: "bug", URL: "https://a.test/1", IDs: []string{"CVE-2026-1"}, Published: day, SourceID: "s", SourceType: "rss"}, day, nil)
	v := l.Lookup([]string{"CVE-2026-1"})
	for _, e := range []model.Env{"zeta", "production", "local", "qa", "dev"} {
		l.AddFinding(model.Finding{VulnID: v.ID, Project: "shop", Env: e, Status: model.StatusOpen})
	}
	f := Filter{AnyStatus: true}
	is := Open(l, f, day)
	if len(is) != 1 || !is[0].ProdOpen {
		t.Fatalf("issues = %+v", is)
	}
	var got []string
	for _, tg := range is[0].Targets {
		got = append(got, string(tg.Env))
	}
	if want := "local,dev,production,qa,zeta"; strings.Join(got, ",") != want { // suggested names first, then by name
		t.Errorf("targets = %v, want %s", got, want)
	}
	if is := Open(l, Filter{Env: "qa"}, day); len(is) != 1 || len(is[0].Targets) != 1 || is[0].Targets[0].Env != "qa" {
		t.Errorf("filter on a custom env: %+v", is)
	}
	if is := Open(l, Filter{Env: "uat"}, day); len(is) != 0 {
		t.Errorf("an environment nobody runs in matches nothing: %+v", is)
	}
}

func TestRecentAndPinnedIssuesLeadTheList(t *testing.T) {
	l := ledger.New(ledger.State{})
	add := func(id string, sev model.Severity, published time.Time) {
		v := l.Create(model.Item{Title: id + " title", URL: "https://a.test/" + id, IDs: []string{id},
			Severity: sev, Published: published, SourceID: "feed", SourceType: "rss"}, published, []string{"php"})
		l.AddFinding(model.Finding{VulnID: v.ID, Project: "shop", Env: model.EnvProd, Status: model.StatusOpen, Applies: model.AppUnknown})
	}
	add("CRIT", model.SevCritical, now.AddDate(0, 0, -20))
	add("NEWS", model.SevUnknown, now.Add(-5*time.Hour))
	add("LOW", model.SevLow, now.AddDate(0, 0, -30))
	ids := func(is []Issue) string {
		var out []string
		for _, i := range is {
			out = append(out, i.ID)
		}
		return strings.Join(out, " ")
	}

	if got := ids(Open(l, Filter{}, now)); got != "CRIT LOW NEWS" {
		t.Fatalf("without a recent window the rank decides: %s", got)
	}
	list := Open(l, Filter{Recent: 72 * time.Hour}, now)
	if got := ids(list); got != "NEWS CRIT LOW" || !list[0].Recent || list[1].Recent {
		t.Fatalf("an issue published in the window comes first: %s", got)
	}

	if _, err := l.Update("LOW", "shop", "", ledger.Update{Actor: "ann", Pin: new(true)}, now); err != nil {
		t.Fatal(err)
	}
	list = Open(l, Filter{Recent: 72 * time.Hour}, now)
	if got := ids(list); got != "LOW NEWS CRIT" || list[0].PinnedBy != "ann" || list[0].Priority[0] != "pinned by ann" {
		t.Fatalf("a pinned issue comes before the recent ones: %s %+v", got, list[0])
	}
	if _, err := l.Update("LOW", "shop", "", ledger.Update{Actor: "ann", Pin: new(false)}, now); err != nil {
		t.Fatal(err)
	}
	if got := ids(Open(l, Filter{Recent: 72 * time.Hour}, now)); got != "NEWS CRIT LOW" {
		t.Fatalf("unpinned, it goes back to its rank: %s", got)
	}

	f := Filter{Recent: 72 * time.Hour}
	for _, is := range Open(l, f, now) {
		one, err := One(l, is.ID, f, now)
		if err != nil || !slices.Equal(one.Why, is.Priority) || len(one.Why) == 0 {
			t.Fatalf("%s: one says %v (%v), the list says %v", is.ID, one.Why, err, is.Priority)
		}
	}
}
