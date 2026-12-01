package feeds

import (
	"time"

	"github.com/b070nd/cvewatch/app/src/model"
)

// parseProjectZero reads the Project Zero blog. Each entry carries a short
// summary and the whole post. Matching runs on the title and summary, so a
// product the post only discusses does not match, while the CVEs are taken
// from the whole post so that it joins the records of the flaws it covers.
func parseProjectZero(body []byte, src model.Source, _ time.Time) ([]model.Item, error) {
	doc, err := decodeFeed(body)
	if err != nil {
		return nil, err
	}
	var items []model.Item
	for _, e := range doc.Entries {
		ids := model.ExtractIDs(e.Title + "\n" + e.Summary + "\n" + plain(e.Content))
		if it, ok := finish(src.ID, e.item(), ids...); ok {
			items = append(items, it)
		}
	}
	return items, nil
}
