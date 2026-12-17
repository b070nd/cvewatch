package export

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/b070nd/cvewatch/app/src/model"
	"github.com/b070nd/cvewatch/app/src/query"
)

type sarifOut struct {
	Runs []struct {
		Results []struct {
			Message   struct{ Text string }
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					}
					Region struct {
						StartLine int `json:"startLine"`
					}
				}
			}
		}
	}
}

func sarifOf(t *testing.T, d Document) sarifOut {
	t.Helper()
	var buf bytes.Buffer
	if err := d.WriteSARIF(&buf); err != nil {
		t.Fatal(err)
	}
	var out sarifOut
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func sarifIssue() []query.Issue {
	return []query.Issue{{
		ID: "CVE-2026-1", Severity: model.SevHigh, Why: []string{"known exploited", "open in prod"},
		Untrusted: query.Untrusted{Title: "Bad bug"},
		Targets: []query.Target{{Project: "shop", Env: model.EnvProd, Status: model.StatusOpen, Matched: []string{"php 8.2"},
			Reasons: []string{"version in range", "tech match"}}},
	}}
}

func TestSARIFMessageCarriesTheReasons(t *testing.T) {
	msg := sarifOf(t, New(sarifIssue(), now)).Runs[0].Results[0].Message.Text
	for _, w := range []string{"Bad bug", "shop/prod", "known exploited; open in prod", "version in range; tech match"} {
		if !strings.Contains(msg, w) {
			t.Errorf("message %q lacks %q", msg, w)
		}
	}
	plain := New([]query.Issue{{ID: "CVE-1", Targets: []query.Target{{Project: "p", Env: model.EnvDev, Status: model.StatusOpen}}}}, now)
	if msg := sarifOf(t, plain).Runs[0].Results[0].Message.Text; strings.Contains(msg, "Priority") || strings.Contains(msg, "Matched") {
		t.Errorf("no reasons, message = %q", msg)
	}
}

func TestSARIFLocateHook(t *testing.T) {
	d := New(sarifIssue(), now)
	loc := sarifOf(t, d).Runs[0].Results[0].Locations[0].PhysicalLocation
	if loc.ArtifactLocation.URI != "config/projects/shop.yaml" || loc.Region.StartLine != 1 {
		t.Fatalf("default location = %+v", loc)
	}
	var gotProject string
	var gotMatched []string
	d.Locate = func(project string, matched []string) (string, int) {
		gotProject, gotMatched = project, matched
		return "projects/shop.yaml", 7
	}
	loc = sarifOf(t, d).Runs[0].Results[0].Locations[0].PhysicalLocation
	if loc.ArtifactLocation.URI != "projects/shop.yaml" || loc.Region.StartLine != 7 || gotProject != "shop" || len(gotMatched) != 1 {
		t.Fatalf("hook location = %+v (%s %v)", loc, gotProject, gotMatched)
	}
	d.Locate = func(string, []string) (string, int) { return "projects/shop.yaml", 0 }
	if got := sarifOf(t, d).Runs[0].Results[0].Locations[0].PhysicalLocation.Region.StartLine; got != 1 {
		t.Errorf("line below 1 must become 1, got %d", got)
	}
	d.Locate = func(string, []string) (string, int) { return "", 5 }
	if got := sarifOf(t, d).Runs[0].Results[0].Locations[0].PhysicalLocation; got.ArtifactLocation.URI != "config/projects/shop.yaml" || got.Region.StartLine != 1 {
		t.Errorf("empty uri must fall back, got %+v", got)
	}
}

func TestLocateIsNotSerialised(t *testing.T) {
	d := New(sarifIssue(), now)
	d.Locate = func(string, []string) (string, int) { return "x", 1 }
	var buf bytes.Buffer
	if err := d.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(buf.String()), "locate") {
		t.Errorf("json: %s", buf.String())
	}
}
