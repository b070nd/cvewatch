package ops

import (
	"strings"
	"testing"

	"github.com/b070nd/cvewatch/app/src/catalog"
	"github.com/b070nd/cvewatch/app/src/model"
	"github.com/b070nd/cvewatch/app/src/projectfile"
)

const importShop = `name: shop
envs: [prod]
techs:
  - {name: php, version: "8.2"}
  - {name: redis, version: "7.2"}
`

const importBOM = `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
 {"name":"magento/product-community-edition","version":"2.4.6","purl":"pkg:composer/magento/product-community-edition@2.4.6"},
 {"name":"php","version":"8.3.1"},
 {"name":"redis-server","version":"7.2","cpe":"cpe:2.3:a:redis:redis:7.2:*:*:*:*:*:*:*"},
 {"name":"redis","version":"4.0.0","purl":"pkg:npm/redis@4.0.0"},
 {"name":"left-pad","version":"1.3.0"},
 {"name":"nginx"}
]}`

func importer(t *testing.T) *Session {
	s := editable(t, nil, "alice")
	s.Cfg.Catalog = catalog.New([]model.Tech{
		{Name: "php", Aliases: []string{"php"}, CPE: []string{"php:php"}},
		{Name: "redis", CPE: []string{"redis:redis"}},
		{Name: "nginx", Aliases: []string{"nginx"}},
		{Name: "magento", CPE: []string{"magento:magento"}, Detect: model.Detect{Packages: []model.PackageHint{{Ecosystem: "composer", Name: "magento/product-community-edition"}}}},
	})
	writeRoot(t, s, "config/projects/shop.yaml", importShop)
	writeRoot(t, s, "sbom.json", importBOM)
	return s
}

func TestImportSBOMProposesNewAndChangedTechs(t *testing.T) {
	s := importer(t)
	change := ProjectChange{Project: "shop", Ops: []projectfile.Op{{Kind: projectfile.KindImportSBOM, Path: "sbom.json"}}}
	p, err := s.EditProject(change)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.Diff, "magento") || !strings.Contains(p.Diff, "8.3.1") || strings.Contains(p.Diff, "+   - {name: redis") || p.Blocked() || p.Saved {
		t.Fatalf("preview wrong:\n%s", p.Diff)
	}
	var skipped string
	for _, h := range p.Hints {
		if strings.Contains(h.Message, "SBOM import skipped") {
			skipped = h.Message
		}
	}
	for _, want := range []string{"redis (no catalog technology)", "left-pad (no catalog technology)", "nginx (no version)"} {
		if !strings.Contains(skipped, want) {
			t.Errorf("hint %q lacks %q", skipped, want)
		}
	}
	if got := readRoot(t, s, "config/projects/shop.yaml"); got != importShop {
		t.Fatalf("a preview wrote the file:\n%s", got)
	}

	change.Save = true
	if p, err = s.EditProject(change); err != nil || !p.Saved {
		t.Fatalf("%+v %v", p, err)
	}
	got := readRoot(t, s, "config/projects/shop.yaml")
	if !strings.Contains(got, "8.3.1") || !strings.Contains(got, "2.4.6") || !strings.Contains(got, "7.2") || strings.Contains(got, "left-pad") {
		t.Errorf("file:\n%s", got)
	}
	evs, err := s.Audit.Events()
	if err != nil || len(evs) != 1 || evs[0].Action != "project" || !strings.Contains(evs[0].Note, "2 change(s)") {
		t.Fatalf("audit: %+v %v", evs, err)
	}
}

func TestImportSBOMChangesNothingWhenTheProjectAgrees(t *testing.T) {
	s := importer(t)
	writeRoot(t, s, "sbom.json", `{"spdxVersion":"SPDX-2.3","packages":[{"name":"php","versionInfo":"8.2"}]}`)
	p, err := s.EditProject(ProjectChange{Project: "shop", Save: true, Ops: []projectfile.Op{{Kind: projectfile.KindImportSBOM, Path: "sbom.json"}}})
	if err != nil || p.Saved || !strings.Contains(p.Diff, "no changes") {
		t.Fatalf("%+v %v", p, err)
	}
	if evs, _ := s.Audit.Events(); len(evs) != 0 {
		t.Fatalf("audit: %+v", evs)
	}
}

func TestImportSBOMRefusesWhatItCannotRead(t *testing.T) {
	s := importer(t)
	writeRoot(t, s, "old.json", `{"bomFormat":"CycloneDX","specVersion":"1.4","components":[]}`)
	for path, want := range map[string]string{"": "needs the path", "missing.json": "no such file", "old.json": "1.5 or newer"} {
		_, err := s.EditProject(ProjectChange{Project: "shop", Ops: []projectfile.Op{{Kind: projectfile.KindImportSBOM, Path: path}}})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v, want %q", path, err, want)
		}
	}
}
