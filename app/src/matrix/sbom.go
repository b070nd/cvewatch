package matrix

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/b070nd/cvewatch/app/src/ecosystem"
	"github.com/b070nd/cvewatch/app/src/model"
)

// parsePURL turns a package URL into a package. The error text is a Skipped line.
// fallbackVersion is used when the purl itself has no version.
func parsePURL(purl, fallbackVersion string) (model.Package, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(purl), "pkg:")
	if !ok {
		return model.Package{}, fmt.Errorf("%q is not a package URL", short(purl))
	}
	rest = strings.TrimLeft(rest, "/")
	rest, _, _ = strings.Cut(rest, "#") // subpath
	rest, _, _ = strings.Cut(rest, "?") // qualifiers
	typ, path, ok := strings.Cut(rest, "/")
	if !ok {
		return model.Package{}, fmt.Errorf("%q is not a valid package URL", short(purl))
	}
	version := ""
	if i := strings.LastIndex(path, "@"); i > strings.LastIndex(path, "/") {
		path, version = path[:i], path[i+1:]
	}
	var segs []string
	for s := range strings.SplitSeq(path, "/") {
		u, err := url.PathUnescape(s)
		if err != nil {
			return model.Package{}, fmt.Errorf("%q is not a valid package URL", short(purl))
		}
		segs = append(segs, u)
	}
	if version, ok = unescape(version); !ok {
		return model.Package{}, fmt.Errorf("%q is not a valid package URL", short(purl))
	}
	eco, ok := ecosystem.FromPURL(typ)
	if !ok {
		return model.Package{}, fmt.Errorf("%q has an unsupported package type %q", short(purl), typ)
	}
	if version == "" {
		version = strings.TrimSpace(fallbackVersion)
	}
	if version == "" {
		return model.Package{}, fmt.Errorf("%q has no version", short(purl))
	}
	name := segs[len(segs)-1]
	namespace := strings.Join(segs[:len(segs)-1], "/")
	switch {
	case name == "":
		return model.Package{}, fmt.Errorf("%q has no name", short(purl))
	case eco == model.EcoMaven && namespace != "":
		name = namespace + ":" + name
	case eco == model.EcoMaven:
		return model.Package{}, fmt.Errorf("%q has no group", short(purl))
	case namespace != "":
		name = namespace + "/" + name
	}
	if eco == model.EcoComposer {
		version = strings.TrimPrefix(version, "v")
	}
	return model.Package{Name: name, Version: version, Ecosystem: eco}, nil
}

func unescape(s string) (string, bool) {
	u, err := url.PathUnescape(s)
	return u, err == nil
}

type cdxBOM struct {
	Metadata struct {
		Component cdxComponent `json:"component"`
	} `json:"metadata"`
	Components []cdxComponent `json:"components"`
}

type cdxComponent struct {
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	PURL       string         `json:"purl"`
	CPE        string         `json:"cpe"`
	Scope      string         `json:"scope"`
	Components []cdxComponent `json:"components"`
}

// parseCycloneDX reads a CycloneDX JSON BOM, including nested components.
func parseCycloneDX(data []byte) (Result, error) {
	var bom cdxBOM
	if err := json.Unmarshal(data, &bom); err != nil {
		return Result{}, err
	}
	var res Result
	var walk func([]cdxComponent)
	walk = func(comps []cdxComponent) {
		for _, c := range comps {
			if c.PURL == "" {
				res.Skipped = append(res.Skipped, fmt.Sprintf("component %q has no purl", short(c.Name)))
			} else if p, err := parsePURL(c.PURL, c.Version); err != nil {
				res.Skipped = append(res.Skipped, "component "+err.Error())
			} else {
				p.Dev = strings.EqualFold(c.Scope, "excluded")
				res.Packages = append(res.Packages, p)
			}
			walk(c.Components)
		}
	}
	walk(bom.Components)
	return res, nil
}

type spdxDoc struct {
	Packages []struct {
		Name         string `json:"name"`
		VersionInfo  string `json:"versionInfo"`
		ExternalRefs []struct {
			ReferenceType    string `json:"referenceType"`
			ReferenceLocator string `json:"referenceLocator"`
		} `json:"externalRefs"`
	} `json:"packages"`
}

// parseSPDX reads an SPDX JSON document; packages are identified by their purl external reference.
func parseSPDX(data []byte) (Result, error) {
	var doc spdxDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return Result{}, err
	}
	var res Result
	for _, sp := range doc.Packages {
		purl := ""
		for _, r := range sp.ExternalRefs {
			if strings.EqualFold(r.ReferenceType, "purl") && r.ReferenceLocator != "" {
				purl = r.ReferenceLocator
				break
			}
		}
		if purl == "" {
			res.Skipped = append(res.Skipped, fmt.Sprintf("package %q has no purl", short(sp.Name)))
			continue
		}
		p, err := parsePURL(purl, sp.VersionInfo)
		if err != nil {
			res.Skipped = append(res.Skipped, "package "+err.Error())
			continue
		}
		res.Packages = append(res.Packages, p)
	}
	return res, nil
}

type Component struct {
	Name    string
	Version string
	Package model.Package // from the purl; Name is empty when there is none or its type is not handled
	CPE     string        // vendor:product, lowercase; empty when there is no usable CPE
}

func ReadSBOMFile(path string) ([]Component, error) {
	if fi, err := os.Stat(path); err == nil && fi.Size() > maxLockfile {
		return nil, fmt.Errorf("%s is larger than %d MiB", path, maxLockfile>>20)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	comps, err := ReadSBOM(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return comps, nil
}

func ReadSBOM(data []byte) ([]Component, error) {
	var head struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		SPDXVersion string `json:"spdxVersion"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return nil, fmt.Errorf("not a JSON SBOM: %w", err)
	}
	switch {
	case head.BOMFormat == "CycloneDX":
		if major, minor, ok := splitVersion(head.SpecVersion); !ok || major != 1 || minor < 5 {
			return nil, fmt.Errorf("CycloneDX specVersion %q is not supported; use 1.5 or newer", head.SpecVersion)
		}
		return cdxComponents(data)
	case strings.HasPrefix(head.SPDXVersion, "SPDX-"):
		if major, minor, ok := splitVersion(strings.TrimPrefix(head.SPDXVersion, "SPDX-")); !ok || major != 2 || minor < 3 {
			return nil, fmt.Errorf("spdxVersion %q is not supported; use SPDX-2.3", head.SPDXVersion)
		}
		return spdxComponents(data)
	}
	return nil, errors.New("not a CycloneDX or SPDX JSON SBOM: it has no bomFormat \"CycloneDX\" and no spdxVersion starting with SPDX-")
}

func splitVersion(v string) (major, minor int, ok bool) {
	a, b, _ := strings.Cut(strings.TrimSpace(v), ".")
	major, err1 := strconv.Atoi(a)
	minor, err2 := strconv.Atoi(b)
	return major, minor, err1 == nil && err2 == nil
}

func cdxComponents(data []byte) ([]Component, error) {
	var bom cdxBOM
	if err := json.Unmarshal(data, &bom); err != nil {
		return nil, err
	}
	var out []Component
	var walk func([]cdxComponent)
	walk = func(comps []cdxComponent) {
		for _, c := range comps {
			out = append(out, newComponent(c.Name, c.Version, c.PURL, c.CPE))
			walk(c.Components)
		}
	}
	if bom.Metadata.Component.Name != "" {
		walk([]cdxComponent{bom.Metadata.Component})
	}
	walk(bom.Components)
	return out, nil
}

func spdxComponents(data []byte) ([]Component, error) {
	var doc spdxDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []Component
	for _, sp := range doc.Packages {
		var purl, cpe string
		for _, r := range sp.ExternalRefs {
			switch strings.ToLower(r.ReferenceType) {
			case "purl":
				purl = cmp.Or(purl, r.ReferenceLocator)
			case "cpe23type", "cpe22type":
				cpe = cmp.Or(cpe, r.ReferenceLocator)
			}
		}
		out = append(out, newComponent(sp.Name, sp.VersionInfo, purl, cpe))
	}
	return out, nil
}

func newComponent(name, version, purl, cpe string) Component {
	c := Component{Name: strings.TrimSpace(name), Version: strings.TrimSpace(version)}
	if p, err := parsePURL(purl, version); err == nil {
		c.Package = p
	}
	var cpeVersion string
	c.CPE, cpeVersion = parseCPE(cpe)
	if c.Version == "" {
		c.Version = c.Package.Version
	}
	if c.Version == "" {
		c.Version = cpeVersion
	}
	return c
}

func parseCPE(s string) (product, version string) {
	s = strings.TrimSpace(s)
	var f []string
	switch {
	case strings.HasPrefix(s, "cpe:2.3:"):
		f = cpeFields(strings.TrimPrefix(s, "cpe:2.3:"))
	case strings.HasPrefix(s, "cpe:/"):
		f = cpeFields(strings.TrimPrefix(s, "cpe:/"))
	}
	if len(f) < 3 || f[1] == "" || f[2] == "" || f[1] == "*" || f[1] == "-" || f[2] == "*" || f[2] == "-" {
		return "", ""
	}
	product = strings.ToLower(f[1] + ":" + f[2])
	if len(f) > 3 && f[3] != "*" && f[3] != "-" {
		version = f[3]
	}
	return product, version
}

func cpeFields(s string) []string {
	var out []string
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
		case c == ':':
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	return append(out, cur.String())
}
