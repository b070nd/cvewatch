package ops

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/b070nd/cvewatch/app/src/config"
)

const locateFile = `name: shop
envs: [dev, prod]
techs:
  - name: nginx
    version: "1.25"
  - {name: php, version: "8.2"}
  - name: "redis"
when@prod:
  techs:
    mysql: "8.0.1"
`

func TestTechLine(t *testing.T) {
	for _, c := range []struct {
		matched []string
		want    int
	}{
		{[]string{"nginx 1.25"}, 4},
		{[]string{"php@8.2"}, 6},
		{[]string{"php"}, 6},
		{[]string{"redis 7"}, 7},
		{[]string{"mysql 8.0.1"}, 10},
		{[]string{"unknown 1"}, 1},
		{[]string{"unknown 1", "php 8.2"}, 6},
		{nil, 1},
		{[]string{"shop"}, 1},
	} {
		if got := techLine(locateFile, c.matched); got != c.want {
			t.Errorf("techLine(%v) = %d, want %d", c.matched, got, c.want)
		}
	}
}

func TestSessionLocate(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "config", "projects")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "shop.yaml"), []byte(locateFile), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &Session{Cfg: &config.Bundle{Root: root}}
	uri, line := s.Locate("shop", []string{"php 8.2"})
	if uri != "config/projects/shop.yaml" || line != 6 {
		t.Errorf("Locate = %s:%d", uri, line)
	}
	if uri, line := s.Locate("missing", []string{"php 8.2"}); uri != "config/projects/missing.yaml" || line != 1 {
		t.Errorf("missing file = %s:%d", uri, line)
	}
}
