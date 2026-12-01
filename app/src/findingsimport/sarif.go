package findingsimport

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/b070nd/cvewatch/app/src/model"
	"github.com/b070nd/cvewatch/app/src/query"
)

// MaxFileSize bounds the findings file Read accepts.
const MaxFileSize = 32 << 20

// Issue is one scanner result, ready to become a finding.
type Issue struct {
	ID       string
	Tool     string
	Rule     string
	Title    string
	Summary  string
	Location string // "uri:line"
	Reason   string
	HelpURI  string
	Severity model.Severity
	CVSS     float64
}

// Report is what one findings file holds: the tools that ran and their issues.
// A tool without issues is still listed, so a clean run closes what it fixed.
type Report struct {
	Tools  []string
	Issues []Issue
}

type text struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown"`
}

type rule struct {
	ID                   string                 `json:"id"`
	ShortDescription     text                   `json:"shortDescription"`
	HelpURI              string                 `json:"helpUri"`
	DefaultConfiguration struct{ Level string } `json:"defaultConfiguration"`
	Properties           map[string]any         `json:"properties"`
}

type result struct {
	RuleID    string `json:"ruleId"`
	RuleIndex *int   `json:"ruleIndex"`
	Rule      struct {
		ID string `json:"id"`
	} `json:"rule"`
	Level     string `json:"level"`
	Message   text   `json:"message"`
	Locations []struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine int `json:"startLine"`
			} `json:"region"`
		} `json:"physicalLocation"`
	} `json:"locations"`
	PartialFingerprints map[string]any `json:"partialFingerprints"`
	Properties          map[string]any `json:"properties"`
}

type document struct {
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name  string `json:"name"`
				Rules []rule `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []result `json:"results"`
	} `json:"runs"`
}

// Read loads a findings file, refusing one over MaxFileSize.
func Read(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("%s is larger than %d MiB", path, MaxFileSize>>20)
	}
	return data, nil
}

// Parse reads a SARIF 2.1.0 document.
func Parse(data []byte) (Report, error) {
	var doc document
	if err := json.Unmarshal(data, &doc); err != nil {
		return Report{}, fmt.Errorf("not a SARIF file: %w", err)
	}
	if !strings.HasPrefix(doc.Version, "2.") {
		return Report{}, fmt.Errorf("not a SARIF 2.1.0 file (version %q)", doc.Version)
	}
	if len(doc.Runs) == 0 {
		return Report{}, errors.New("the SARIF file has no runs")
	}
	var rep Report
	seen := map[string]bool{}
	for _, run := range doc.Runs {
		tool := toolName(run.Tool.Driver.Name)
		if !slices.Contains(rep.Tools, tool) {
			rep.Tools = append(rep.Tools, tool)
		}
		rules := map[string]rule{}
		for _, r := range run.Tool.Driver.Rules {
			rules[r.ID] = r
		}
		for _, res := range run.Results {
			is := issueOf(tool, res, run.Tool.Driver.Rules, rules)
			if !seen[is.ID] {
				seen[is.ID] = true
				rep.Issues = append(rep.Issues, is)
			}
		}
	}
	return rep, nil
}

func toolName(s string) string {
	if s = query.Clip(s, 60); s != "" {
		return s
	}
	return "scanner"
}

func issueOf(tool string, res result, list []rule, rules map[string]rule) Issue {
	id := res.RuleID
	if id == "" {
		id = res.Rule.ID
	}
	r, ok := rules[id]
	if !ok && res.RuleIndex != nil && *res.RuleIndex >= 0 && *res.RuleIndex < len(list) {
		r = list[*res.RuleIndex]
		if id == "" {
			id = r.ID
		}
	}
	msg := query.Clip(firstText(res.Message), 500)
	var uri string
	var line int
	if len(res.Locations) > 0 {
		pl := res.Locations[0].PhysicalLocation
		uri, line = query.Clip(pl.ArtifactLocation.URI, 300), pl.Region.StartLine
	}
	loc := uri
	if uri != "" && line > 0 {
		loc += ":" + strconv.Itoa(line)
	}
	title := query.Clip(r.ShortDescription.Text, 160)
	if title == "" {
		title = query.Clip(msg, 160)
	}
	if title == "" {
		title = id
	}
	summary := msg
	if loc != "" {
		summary = strings.TrimSpace(msg + " (" + loc + ")")
	}
	reason := "reported by " + tool
	if id != "" {
		reason += " rule " + id
	}
	if loc != "" {
		reason += " at " + loc
	}
	score := securityScore(res.Properties)
	if score == 0 {
		score = securityScore(r.Properties)
	}
	level := res.Level
	if level == "" {
		level = r.DefaultConfiguration.Level
	}
	if loc == "" {
		loc = id
	}
	return Issue{ID: issueID(tool, id, res.PartialFingerprints, uri, line, msg), Tool: tool, Rule: id, Title: title, Summary: summary,
		Location: loc, Reason: reason, HelpURI: query.Clip(r.HelpURI, 300), Severity: severityOf(score, level), CVSS: score}
}

func firstText(t text) string {
	if t.Text != "" {
		return t.Text
	}
	return t.Markdown
}

// securityScore reads the security-severity property (a CVSS-like number, as a
// number or a string); zero when absent or out of range.
func securityScore(props map[string]any) float64 {
	var n float64
	switch v := props["security-severity"].(type) {
	case float64:
		n = v
	case string:
		n, _ = strconv.ParseFloat(strings.TrimSpace(v), 64)
	}
	if n <= 0 || n > 10 {
		return 0
	}
	return n
}

func severityOf(score float64, level string) model.Severity {
	if score > 0 {
		return model.SeverityFromCVSS(score)
	}
	switch strings.ToLower(level) {
	case "error":
		return model.SevHigh
	case "", "warning":
		return model.SevMedium
	case "note":
		return model.SevLow
	}
	return model.SevUnknown
}

// issueID is stable across scans of the same finding: the tool, the rule and
// the scanner's own fingerprints, or where and what when it gives none.
func issueID(tool, rule string, fp map[string]any, uri string, line int, msg string) string {
	var parts []string
	for k, v := range fp {
		parts = append(parts, k+"="+fmt.Sprint(v))
	}
	slices.Sort(parts)
	if len(parts) == 0 {
		parts = []string{uri, strconv.Itoa(line), msg}
	}
	sum := sha256.Sum256([]byte(strings.Join(append([]string{tool, rule}, parts...), "\x00")))
	return Prefix + slug(tool) + "-" + strings.ToUpper(hex.EncodeToString(sum[:5]))
}

func slug(tool string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(tool) {
		switch {
		case r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r)):
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	if len(s) > 12 {
		s = strings.Trim(s[:12], "-")
	}
	if s == "" {
		return "X"
	}
	return s
}
