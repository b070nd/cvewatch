package feeds

import (
	"reflect"
	"testing"
	"time"

	"github.com/b070nd/cvewatch/app/src/model"
	"github.com/b070nd/cvewatch/app/src/relevance"
)

const gcpFixture = `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
 <entry>
  <title>GCP-2025-091</title>
  <updated>2026-01-02T01:00:00.224806+00:00</updated>
  <link rel="alternate" href="https://docs.cloud.google.com/support/bulletins/index#gcp-2025-091"/>
  <content type="html"><![CDATA[<p><strong>Published:</strong> 2025-12-28</p><table>
<thead><tr><th>Description</th><th>Severity</th><th>Notes</th></tr></thead>
<tbody><tr>
<td><p>A vulnerability was found in PHP 8.5 &lt; 8.5.13. App Engine Standard and Cloud Run functions are affected.</p></td>
<td>Critical</td>
<td><ul><li><a href="https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2025-123903">CVE-2025-123903</a></li>
<li><a href="https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2025-123904">CVE-2025-123904</a></li></ul></td>
</tr></tbody></table>]]></content>
 </entry>
 <entry>
  <title>GCP-2025-090</title>
  <updated>2026-01-02T01:00:00.224806+00:00</updated>
  <link rel="alternate" href="https://docs.cloud.google.com/support/bulletins/index#gcp-2025-090"/>
  <content type="html"><![CDATA[<p><strong>Published:</strong> 2025-12-27</p><table><tbody>
<tr><td><p>A container escape was found in GKE Sandbox. Upgrade your nodes.</p></td><td>Medium</td><td>None</td></tr>
<tr><td><p>A second issue affects GKE on bare metal.</p></td><td>High</td><td>None</td></tr>
</tbody></table>]]></content>
 </entry>
 <entry>
  <title>GCP-2025-012</title>
  <updated>2026-01-02T01:00:00.224806+00:00</updated>
  <link rel="alternate" href="https://docs.cloud.google.com/support/bulletins/index#gcp-2025-012"/>
  <content type="html"><![CDATA[<p><strong>Published:</strong> 2025-03-01</p><table><tbody>
<tr><td><p>An old bulletin.</p></td><td>Low</td><td>None</td></tr></tbody></table>]]></content>
 </entry>
</feed>`

func TestGCPBulletins(t *testing.T) {
	items := fetch(t, body(gcpFixture), "gcp", model.FeedState{})
	if len(items) != 2 {
		t.Fatalf("got %d items, want 2: the bulletin's own date, not the feed's rebuild time, decides what is recent", len(items))
	}
	a := items[0]
	if a.Title != "GCP-2025-091: A vulnerability was found in PHP 8.5 < 8.5.13." {
		t.Errorf("title = %q", a.Title)
	}
	if a.Summary != "A vulnerability was found in PHP 8.5 < 8.5.13. App Engine Standard and Cloud Run functions are affected." {
		t.Errorf("summary = %q", a.Summary)
	}
	if want := []string{"CVE-2025-123903", "CVE-2025-123904", "GCP-2025-091"}; !reflect.DeepEqual(a.IDs, want) {
		t.Errorf("ids = %v, want %v", a.IDs, want)
	}
	if !a.Published.Equal(time.Date(2025, 12, 28, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("published = %v", a.Published)
	}
	if a.Severity != model.SevCritical || a.SourceType != "gcp" || a.URL != "https://docs.cloud.google.com/support/bulletins/index#gcp-2025-091" {
		t.Errorf("item = %+v", a)
	}
	b := items[1]
	if b.Severity != model.SevHigh {
		t.Errorf("severity = %v, want the highest row", b.Severity)
	}
	if want := []string{"GCP-2025-090"}; !reflect.DeepEqual(b.IDs, want) {
		t.Errorf("ids = %v, want %v: bulletins without CVEs need their own key, their URLs differ only in the fragment", b.IDs, want)
	}
	if b.Summary != "A container escape was found in GKE Sandbox. Upgrade your nodes. A second issue affects GKE on bare metal." {
		t.Errorf("summary = %q", b.Summary)
	}
	if model.RefKind(a.SourceType) != model.RefAdvisory {
		t.Errorf("ref kind = %s", model.RefKind(a.SourceType))
	}
}

func TestGCPBulletinMatchesTechByText(t *testing.T) {
	it := fetch(t, body(gcpFixture), "gcp", model.FeedState{})[0]
	j := relevance.New([]model.Tech{{Name: "php", CPE: []string{"php:php"}}, {Name: "kubernetes", Aliases: []string{"kubernetes", "gke"}}})
	v := j.Judge(it, []relevance.Target{{Project: "shop", Env: model.EnvProd, Techs: []model.ProjectTech{{Name: "php", Version: "8.5.2"}, {Name: "kubernetes"}}}})
	if len(v.Matches) != 1 || v.Matches[0].Installed[0].Name != "php" {
		t.Fatalf("verdict = %+v, want php only", v)
	}
}

func TestProjectZero(t *testing.T) {
	const fixture = `<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom">
<entry><title type="html">VirtualBox Process Hardening on Windows</title>
<link href="https://projectzero.google/2025/12/virtualbox.html" rel="alternate" type="text/html"/>
<published>2025-12-23T00:00:00-08:00</published><updated>2025-12-23T00:00:00-08:00</updated>
<content type="html">&lt;p&gt;Oracle fixed this as CVE-2025-87268 and CVE-2025-87269. We also looked at Chrome and Safari.&lt;/p&gt;</content>
<summary type="html">A look at how VirtualBox hardens its process on Windows.</summary></entry>
<entry><title type="html">Policy and Disclosure: 2026 Edition</title>
<link href="https://projectzero.google/2025/12/policy.html" rel="alternate" type="text/html"/>
<published>2025-12-13T00:00:00-08:00</published>
<content type="html">&lt;p&gt;No CVE here.&lt;/p&gt;</content>
<summary type="html">Our disclosure policy.</summary></entry>
</feed>`
	items := fetch(t, body(fixture), "projectzero", model.FeedState{})
	if len(items) != 2 {
		t.Fatalf("got %d items", len(items))
	}
	a := items[0]
	if a.Summary != "A look at how VirtualBox hardens its process on Windows." {
		t.Errorf("summary = %q, want the short summary so the post's passing mentions do not match", a.Summary)
	}
	if want := []string{"CVE-2025-87268", "CVE-2025-87269"}; !reflect.DeepEqual(a.IDs, want) {
		t.Errorf("ids = %v, want %v from the whole post", a.IDs, want)
	}
	if model.RefKind(a.SourceType) != model.RefArticle {
		t.Errorf("ref kind = %s", model.RefKind(a.SourceType))
	}
	if len(items[1].IDs) != 0 {
		t.Errorf("ids = %v", items[1].IDs)
	}
}
