package export

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/b070nd/cvewatch/app/src/model"
	"github.com/b070nd/cvewatch/app/src/query"
)

const vexContext = "https://openvex.dev/ns/v0.2.0"

var vexJustifications = []string{
	"component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
	"vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist",
}

type vexDoc struct {
	Context    string         `json:"@context"`
	ID         string         `json:"@id"`
	Author     string         `json:"author"`
	Timestamp  string         `json:"timestamp"`
	Version    int            `json:"version"`
	Tooling    string         `json:"tooling"`
	Statements []vexStatement `json:"statements"`
}

type vexVuln struct {
	ID          string   `json:"@id,omitempty"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
}

type vexProduct struct {
	ID string `json:"@id"`
}

type vexStatement struct {
	Vulnerability   vexVuln      `json:"vulnerability"`
	Timestamp       string       `json:"timestamp"`
	Products        []vexProduct `json:"products"`
	Status          string       `json:"status"`
	StatusNotes     string       `json:"status_notes,omitempty"`
	Justification   string       `json:"justification,omitempty"`
	ImpactStatement string       `json:"impact_statement,omitempty"`
	ActionStatement string       `json:"action_statement,omitempty"`
}

func (d Document) WriteOpenVEX(w io.Writer) error {
	statements := []vexStatement{}
	for _, is := range d.Issues {
		v := vexVuln{Name: is.ID, Description: is.Untrusted.Title, Aliases: slices.Clone(is.Aliases)}
		if strings.HasPrefix(is.ID, "CVE-") {
			v.ID = "https://nvd.nist.gov/vuln/detail/" + is.ID
		}
		for _, t := range is.Targets {
			ts := stamp(t.Updated)
			if ts == "" {
				ts = d.GeneratedAt.UTC().Format(time.RFC3339)
			}
			s := vexStatement{Vulnerability: v, Timestamp: ts, Products: []vexProduct{{ID: vexProductID(t)}}}
			s.Status, s.Justification, s.ImpactStatement, s.ActionStatement, s.StatusNotes = vexVerdict(t)
			statements = append(statements, s)
		}
	}
	slices.SortStableFunc(statements, func(a, b vexStatement) int {
		if c := strings.Compare(a.Vulnerability.Name, b.Vulnerability.Name); c != 0 {
			return c
		}
		return strings.Compare(a.Products[0].ID, b.Products[0].ID)
	})
	body, err := json.Marshal(statements)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(append(body, d.GeneratedAt.UTC().Format(time.RFC3339)...))
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(vexDoc{
		Context: vexContext, ID: "urn:cvewatch:openvex:" + hex.EncodeToString(sum[:]), Author: "cvewatch",
		Timestamp: d.GeneratedAt.UTC().Format(time.RFC3339), Version: 1, Tooling: "cvewatch", Statements: statements,
	})
}

func vexProductID(t query.Target) string {
	id := "pkg:generic/"
	if t.Vendor != "" {
		id += url.PathEscape(t.Vendor) + "/"
	}
	return id + url.PathEscape(t.Project) + "@" + url.PathEscape(string(t.Env))
}

func vexVerdict(t query.Target) (status, justification, impact, action, notes string) {
	// a person's word first, then cvewatch's own verdicts, then ignored and open
	switch {
	case t.Status == model.StatusFixed:
		return "fixed", "", "", "", t.Note
	case t.Status == model.StatusNotAffected:
		impact = t.Note
		if impact == "" {
			impact = "Marked not affected by a person."
		}
		return "not_affected", vexJustification(t.Note), impact, "", ""
	case t.Retired != "":
		return "not_affected", "component_not_present", retiredText(t.Retired), "", ""
	case t.Applies == model.AppNotAffected:
		return "not_affected", "vulnerable_code_not_present", "The installed version is outside the affected range.", "", ""
	case t.Status == model.StatusIgnored:
		action = "Ignored: the risk is accepted and nothing is planned."
		if t.Note != "" {
			action += " " + t.Note
		}
		return "affected", "", "", action, ""
	case t.Applies == model.AppUnknown:
		return "under_investigation", "", "", "", "A matching technology is installed, but the affected range could not be checked against its version." + vexOwnership(t)
	}
	return "affected", "", "", "Not fixed yet." + vexOwnership(t), ""
}

func retiredText(r string) string {
	if r == string(model.RetiredUninstalled) {
		return "What matched is no longer installed."
	}
	return "It is still installed, but the advisory no longer matches it."
}

func vexOwnership(t query.Target) string {
	var s string
	if t.Owner != "" {
		s += " Owner: " + t.Owner + "."
	}
	if !t.Due.IsZero() {
		s += " Due: " + day(t.Due)
		if t.Overdue {
			s += " (overdue)"
		}
		s += "."
	}
	if t.Ticket != "" {
		s += " Ticket: " + t.Ticket + "."
	}
	return s
}

func vexJustification(note string) string {
	n := strings.ToLower(note) // a justification named in the note wins, with spaces or underscores
	for _, j := range vexJustifications {
		if strings.Contains(n, j) || strings.Contains(n, strings.ReplaceAll(j, "_", " ")) {
			return j
		}
	}
	return "vulnerable_code_not_in_execute_path"
}
