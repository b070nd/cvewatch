package ops

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/b070nd/cvewatch/app/src/catalog"
	"github.com/b070nd/cvewatch/app/src/matrix"
	"github.com/b070nd/cvewatch/app/src/model"
	"github.com/b070nd/cvewatch/app/src/projectfile"
)

// importSBOMOps replaces each import_sbom op with the set_tech ops it stands
// for: the techs that are new to the project or have another version.
func (s *Session) importSBOMOps(f *projectfile.File, list []projectfile.Op) ([]projectfile.Op, []string, error) {
	var out []projectfile.Op
	var skipped []string
	for _, op := range list {
		if op.Kind != projectfile.KindImportSBOM {
			out = append(out, op)
			continue
		}
		path := strings.TrimSpace(op.Path)
		if path == "" {
			return nil, nil, errors.New("import_sbom needs the path of an SBOM file")
		}
		comps, err := matrix.ReadSBOMFile(projectfile.ResolvePath(s.Cfg.Root, path))
		if err != nil {
			return nil, nil, fmt.Errorf("import_sbom: %w", err)
		}
		techs, skips := techsFromSBOM(s.Catalog(), comps)
		for _, t := range techs {
			if !slices.ContainsFunc(f.Project().Techs, func(p model.ProjectTech) bool {
				return strings.EqualFold(p.Name, t.Name) && p.Version == t.Version
			}) {
				out = append(out, projectfile.Op{Kind: projectfile.KindSetTech, Tech: t.Name, Version: t.Version})
			}
		}
		skipped = append(skipped, skips...)
	}
	return out, skipped, nil
}

// techsFromSBOM maps components to catalog techs, one entry per tech: the
// first component that names it with a version.
func techsFromSBOM(cat *catalog.Catalog, comps []matrix.Component) ([]model.ProjectTech, []string) {
	var techs []model.ProjectTech
	var skipped []string
	seen := map[string]string{}
	skip := func(s string) {
		if !slices.Contains(skipped, s) {
			skipped = append(skipped, s)
		}
	}
	for _, c := range comps {
		name := cmpName(c)
		t, ok := techOfComponent(cat, c)
		switch {
		case !ok:
			skip(name + " (no catalog technology)")
		case c.Version == "":
			skip(name + " (no version)")
		case seen[t.Name] == "":
			seen[t.Name] = c.Version
			techs = append(techs, model.ProjectTech{Name: t.Name, Version: c.Version})
		case seen[t.Name] != c.Version:
			skip(fmt.Sprintf("%s %s (%s %s is used)", name, c.Version, t.Name, seen[t.Name]))
		}
	}
	return techs, skipped
}

func cmpName(c matrix.Component) string {
	if c.Name != "" {
		return c.Name
	}
	return "(unnamed component)"
}

// techOfComponent tries the package, then the CPE, then the plain name.
func techOfComponent(cat *catalog.Catalog, c matrix.Component) (model.Tech, bool) {
	if c.Package.Name != "" {
		if t, ok := cat.ForPackage(c.Package.Ecosystem, c.Package.Name); ok {
			return t, true
		}
	}
	if c.CPE != "" {
		for _, t := range cat.All() {
			if slices.Contains(t.CPE, c.CPE) {
				return t, true
			}
		}
	}
	if c.Package.Name != "" {
		return model.Tech{}, false // a library of a package ecosystem is not the product of the same name: npm redis is not Redis
	}
	return cat.ForTerm(c.Name)
}

func skippedComponentsHint(skipped []string) projectfile.Hint {
	const shown = 10
	msg := fmt.Sprintf("the SBOM import skipped %d component(s): %s", len(skipped), strings.Join(skipped[:min(len(skipped), shown)], ", "))
	if more := len(skipped) - shown; more > 0 {
		msg += fmt.Sprintf(", and %d more", more)
	}
	return projectfile.Hint{Level: "info", Field: "techs", Message: msg}
}
