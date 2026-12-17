package inventory

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/b070nd/cvewatch/app/src/config"
	"github.com/b070nd/cvewatch/app/src/model"
)

func TestLiveTechsFollowProjectFiles(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "composer.lock"), []byte(`{"packages":[]}`), 0o644)
	os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM php:8.3-fpm\n"), 0o644)
	cfg := &config.Bundle{Techs: []model.Tech{{Name: "php", Aliases: []string{"php"}, Detect: model.Detect{Images: []string{"php"}}}}, Projects: []model.Project{{
		Name: "p", Techs: []model.ProjectTech{{Name: "php", Version: "8.2"}},
		Lockfiles: []model.Lockfile{{Type: "composer", Path: filepath.Join(dir, "composer.lock")}},
	}}}
	before := FilesStamp(cfg)
	tg := Load(cfg).Targets()[0]
	if len(tg.Techs) != 1 || tg.Techs[0].Version != "8.3" {
		t.Fatalf("techs = %+v, want php 8.3", tg.Techs)
	}
	os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM php:8.4-fpm-alpine\n"), 0o644)
	if FilesStamp(cfg) == before {
		t.Fatal("stamp ignored a changed Dockerfile")
	}
}
