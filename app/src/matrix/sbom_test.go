package matrix

import (
	"strings"
	"testing"

	"github.com/b070nd/cvewatch/app/src/model"
)

func TestReadSBOMCycloneDX(t *testing.T) {
	got, err := ReadSBOM([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6",
	 "metadata":{"component":{"name":"MariaDB","version":"10.11.6","cpe":"cpe:2.3:a:mariadb:mariadb:10.11.6:*:*:*:*:*:*:*"}},
	 "components":[
	  {"name":"magento/product-community-edition","version":"2.4.6","purl":"pkg:composer/magento/product-community-edition@2.4.6",
	   "components":[{"name":"nested","purl":"pkg:npm/nested@1.2.3"}]},
	  {"name":"nginx","cpe":"cpe:/a:f5:nginx:1.25.3"},
	  {"name":"nope","version":"1","purl":"pkg:cargo/nope@1"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := []Component{
		{Name: "MariaDB", Version: "10.11.6", CPE: "mariadb:mariadb"},
		{Name: "magento/product-community-edition", Version: "2.4.6", Package: model.Package{Name: "magento/product-community-edition", Version: "2.4.6", Ecosystem: model.EcoComposer}},
		{Name: "nested", Version: "1.2.3", Package: model.Package{Name: "nested", Version: "1.2.3", Ecosystem: model.EcoNPM}},
		{Name: "nginx", Version: "1.25.3", CPE: "f5:nginx"},
		{Name: "nope", Version: "1"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("component %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestReadSBOMSPDX(t *testing.T) {
	got, err := ReadSBOM([]byte(`{"spdxVersion":"SPDX-2.3","packages":[
	 {"name":"redis","versionInfo":"7.2.4","externalRefs":[{"referenceType":"cpe23Type","referenceLocator":"cpe:2.3:a:redis:redis:7.2.4:*:*:*:*:*:*:*"}]},
	 {"name":"symfony/console","versionInfo":"v6.4.0","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:composer/symfony/console@v6.4.0"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].CPE != "redis:redis" || got[0].Version != "7.2.4" || got[0].Package.Name != "" {
		t.Fatalf("redis: %+v", got)
	}
	if got[1].Package.Name != "symfony/console" || got[1].Package.Version != "6.4.0" || got[1].Version != "v6.4.0" {
		t.Fatalf("symfony: %+v", got[1])
	}
}

func TestReadSBOMRejectsOtherFormatsAndVersions(t *testing.T) {
	for doc, want := range map[string]string{
		`{"bomFormat":"CycloneDX","specVersion":"1.4"}`:      "1.5 or newer",
		`{"bomFormat":"CycloneDX"}`:                          "1.5 or newer",
		`{"bomFormat":"CycloneDX","specVersion":"2.0"}`:      "1.5 or newer",
		`{"spdxVersion":"SPDX-2.2"}`:                         "SPDX-2.3",
		`{"spdxVersion":"SPDX-3.0"}`:                         "SPDX-2.3",
		`{"name":"x"}`:                                       "not a CycloneDX or SPDX",
		`<bom xmlns="http://cyclonedx.org/schema/bom/1.5"/>`: "not a JSON SBOM",
	} {
		if _, err := ReadSBOM([]byte(doc)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", doc, err, want)
		}
	}
}

func TestParseCPE(t *testing.T) {
	for in, want := range map[string][2]string{
		"cpe:2.3:a:Redis:Redis:7.2:*:*:*:*:*:*:*":      {"redis:redis", "7.2"},
		"cpe:2.3:a:vendor:prod\\:x:*:*:*:*:*:*:*:*":    {"vendor:prod:x", ""},
		"cpe:/a:php:php:8.3":                           {"php:php", "8.3"},
		"cpe:2.3:a:*:php:8.3:*:*:*:*:*:*:*":            {"", ""},
		"cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*": {"linux:linux_kernel", ""},
		"redis": {"", ""},
	} {
		if p, v := parseCPE(in); p != want[0] || v != want[1] {
			t.Errorf("%s = %q %q, want %q %q", in, p, v, want[0], want[1])
		}
	}
}
