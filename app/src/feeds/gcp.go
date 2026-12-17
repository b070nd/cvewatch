package feeds

import (
	"regexp"
	"strings"
	"time"

	"github.com/b070nd/cvewatch/app/src/model"
)

var (
	gcpID        = regexp.MustCompile(`(?i)^GCP-\d{4}-\d+$`)
	gcpPublished = regexp.MustCompile(`(?i)Published:\s*(?:</strong>)?\s*(\d{4}-\d{2}-\d{2})`)
	gcpRow       = regexp.MustCompile(`(?is)<tr[^>]*>(.*?)</tr>`)
	gcpCell      = regexp.MustCompile(`(?is)<td[^>]*>(.*?)</td>`)
)

// parseGCP reads Google Cloud security bulletins. Every entry's <updated> is
// the time the feed was regenerated, so the date printed in the bulletin is
// used instead; otherwise the whole feed would look new after each rebuild.
// Each table row holds a description, a severity and notes with the CVEs.
// No product data is set: it would stop text matching on the third-party
// products the bulletins are mostly about (VMware, PHP, the Linux kernel).
func parseGCP(body []byte, src model.Source, _ time.Time) ([]model.Item, error) {
	doc, err := decodeFeed(body)
	if err != nil {
		return nil, err
	}
	var items []model.Item
	for _, e := range doc.Entries {
		if it, ok := gcpItem(src.ID, e); ok {
			items = append(items, it)
		}
	}
	return items, nil
}

func gcpItem(srcID string, e atomEntry) (model.Item, bool) {
	content := firstNonEmpty(e.Content, e.Summary)
	it := model.Item{URL: e.link(), Published: parseTime(e.Published)}
	if m := gcpPublished.FindStringSubmatch(content); m != nil {
		it.Published = parseTime(m[1])
	}
	var descs []string
	for _, row := range gcpRow.FindAllStringSubmatch(content, -1) {
		cells := gcpCell.FindAllStringSubmatch(row[1], -1)
		if len(cells) < 2 {
			continue
		}
		descs = append(descs, plain(cells[0][1]))
		if s := model.ParseSeverity(plain(cells[1][1])); s.Rank() > it.Severity.Rank() {
			it.Severity = s
		}
	}
	it.Summary = strings.Join(descs, " ")
	if it.Summary == "" {
		it.Summary = gcpPublished.ReplaceAllString(plain(content), "")
	}
	id := strings.ToUpper(plain(e.Title))
	it.Title = id
	if s := truncate(firstSentence(it.Summary), 200); s != "" {
		it.Title = id + ": " + s
	}
	ids := model.ExtractIDs(content)
	if gcpID.MatchString(id) {
		ids = append(ids, id) // bulletin URLs differ only in their fragment, so the id keeps them apart
	}
	return finish(srcID, it, ids...)
}
