// Package model holds the types shared by every other package.
// Configuration types carry yaml tags so one struct serves file and runtime.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Env is a deployment environment. The name is free: a lowercase slug.
type Env string

// The names the tool knows something about. Any other slug is allowed.
const (
	EnvLocal   Env = "local"
	EnvDev     Env = "dev"
	EnvInt     Env = "int"
	EnvStaging Env = "staging"
	EnvProd    Env = "prod"
)

// SuggestedEnvs are offered as hints and sort first, in this order.
var SuggestedEnvs = []Env{EnvLocal, EnvDev, EnvInt, EnvStaging, EnvProd}

// LegacyEnvs is what a project file without envs means, as it always did.
var LegacyEnvs = []Env{EnvDev, EnvInt, EnvStaging, EnvProd}

var envSlug = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// Valid says whether e is a usable name: a lowercase slug of 1 to 32 characters.
func (e Env) Valid() bool { return envSlug.MatchString(string(e)) }

// IsProd says whether e is a production environment: prod or production, also
// with a region or similar around it (prod-eu, eu_prod, production-us). A
// leading non or pre (non-prod, pre-prod) makes it the opposite.
func IsProd(e Env) bool {
	s := string(e)
	if s == "prod" || s == "production" {
		return true
	}
	for _, w := range []string{"prod", "production"} {
		for _, sep := range []string{"-", "_"} {
			if strings.HasPrefix(s, w+sep) {
				return true
			}
			if head, ok := strings.CutSuffix(s, sep+w); ok {
				last := head[strings.LastIndexAny(head, "-_")+1:]
				if last != "non" && last != "pre" && last != "not" && last != "no" {
					return true
				}
			}
		}
	}
	return false
}

// IsDevLike says whether e is a development environment, where
// development-only packages count by default.
func IsDevLike(e Env) bool {
	if IsProd(e) {
		return false
	}
	switch e {
	case EnvLocal, EnvDev, EnvInt, "development", "test":
		return true
	}
	return false
}

// EnvLess orders suggested names first, in their order, then the rest by name.
func EnvLess(a, b Env) bool {
	ia, ib := slices.Index(SuggestedEnvs, a), slices.Index(SuggestedEnvs, b)
	switch {
	case ia >= 0 && ib >= 0:
		return ia < ib
	case ia >= 0:
		return true
	case ib >= 0:
		return false
	}
	return a < b
}

// EnvCompare is EnvLess as a three-way comparison for slices.SortFunc.
func EnvCompare(a, b Env) int {
	switch {
	case a == b:
		return 0
	case EnvLess(a, b):
		return -1
	}
	return 1
}

// SortEnvs sorts in place with EnvLess.
func SortEnvs(envs []Env) { slices.SortStableFunc(envs, EnvCompare) }

// Status tracks whether the fix for one finding has been dealt with.
type Status string

const (
	StatusOpen    Status = "open"
	StatusFixed   Status = "fixed"
	StatusIgnored Status = "ignored"
	// StatusNotAffected is a human assertion (VEX-style) that the issue does not
	// apply here. It needs a reason. It is separate from the derived
	// Applicability, which comes from version ranges.
	StatusNotAffected Status = "not_affected"
)

// Severity is ordered. Unknown ranks lowest, so once a minimum severity is
// set, unrated items fall below it.
type Severity string

const (
	SevUnknown  Severity = "unknown"
	SevLow      Severity = "low"
	SevMedium   Severity = "medium"
	SevHigh     Severity = "high"
	SevCritical Severity = "critical"
)

func (s Severity) Rank() int {
	switch s {
	case SevLow:
		return 1
	case SevMedium:
		return 2
	case SevHigh:
		return 3
	case SevCritical:
		return 4
	}
	return 0
}

// AtLeast reports whether s meets a minimum; the zero minimum accepts everything.
func (s Severity) AtLeast(min Severity) bool { return s.Rank() >= min.Rank() }

func ParseSeverity(v string) Severity {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "low":
		return SevLow
	case "medium", "moderate":
		return SevMedium
	case "high", "important":
		return SevHigh
	case "critical":
		return SevCritical
	}
	return SevUnknown
}

// SeverityFromCVSS maps a CVSS v3 base score to a severity band.
func SeverityFromCVSS(score float64) Severity {
	switch {
	case score >= 9:
		return SevCritical
	case score >= 7:
		return SevHigh
	case score >= 4:
		return SevMedium
	case score > 0:
		return SevLow
	}
	return SevUnknown
}

// ---- configuration ----

// Source is one feed to poll (app/sources/*.yaml).
type Source struct {
	ID       string            `yaml:"id"`
	Type     string            `yaml:"type"` // rss | hn | nvd | kev | ghsa | csaf | cve | gcp | projectzero
	URL      string            `yaml:"url"`  // may contain {since} (RFC3339) and {since_unix}
	Headers  map[string]string `yaml:"headers"`
	AuthEnv  string            `yaml:"auth_env"` // env var holding a token, sent as "Authorization: Bearer"; unset or empty sends nothing
	Disabled bool              `yaml:"disabled"`
	// MatchTitleOnly limits tech matching to the title. Use it for firehoses
	// like NVD, whose descriptions mention platforms ("... written in PHP").
	MatchTitleOnly bool `yaml:"match_title_only"`
	// MatchStructured makes a tech that has CPE names match only on the
	// feed's product data. Freshly published NVD entries have none until
	// NVD analyses them; with this set they wait instead of matching on
	// words like "PHP" in the description.
	MatchStructured bool `yaml:"match_structured"`
}

// Tech is a supported technology. Items are matched on its aliases
// (whole words, case-insensitive); Name is used when no aliases are given.
// An item containing any exclude term is not about this tech, which filters
// advisories that only name it as a platform ("plugin for WordPress ... PHP").
//
// CPE lists "vendor:product" names (as in NVD's CPE data, e.g. php:php). When
// an item carries structured CPE data, those names decide the match instead
// of free text, which removes most "mentioned in passing" noise.
type Tech struct {
	Name     string   `yaml:"name"` // short key used in project files: php, fortios
	Aliases  []string `yaml:"aliases"`
	Excludes []string `yaml:"excludes"`
	CPE      []string `yaml:"cpe"`

	// Catalog metadata. Only Name is needed for matching; the rest lets
	// setup offer the technology, recognise it in a repository and attach
	// its vendor's advisory feed.
	Title    string   `yaml:"title"`    // display name: "Fortinet FortiOS"
	Category string   `yaml:"category"` // see package catalog for the values
	Vendor   string   `yaml:"vendor"`
	Source   string   `yaml:"source"`   // open, closed or mixed
	Scheme   string   `yaml:"scheme"`   // version ordering: empty (dotted numbers, semver-like), pypi, maven or go
	Detect   Detect   `yaml:"detect"`   // how to recognise it in a repository
	Feeds    []Source `yaml:"feeds"`    // vendor advisory feeds that switch on with the technology
	Disabled bool     `yaml:"disabled"` // in a user catalog: drop the shipped entry of this name
}

// Detect says how a technology shows up in a repository.
type Detect struct {
	Files    []string      `yaml:"files"`    // marker file names, e.g. wp-config.php
	Images   []string      `yaml:"images"`   // container image names without registry or tag, e.g. postgres
	Packages []PackageHint `yaml:"packages"` // lockfile packages that imply it, e.g. composer magento/product-community-edition
	Versions []VersionHint `yaml:"versions"` // where its version can be read
}

type PackageHint struct {
	Ecosystem string `yaml:"ecosystem"`
	Name      string `yaml:"name"`
}

type VersionHint struct {
	File    string `yaml:"file"`    // base name, e.g. .nvmrc
	Pattern string `yaml:"pattern"` // regular expression with one capture group holding the version
}

func (t Tech) Terms() []string {
	if len(t.Aliases) > 0 {
		return t.Aliases
	}
	return []string{t.Name}
}

// Project is one monitored system (app/config/projects/*.yaml). The top level
// holds for every environment; a when@<env> block holds only what differs there.
type Project struct {
	Name      string        `yaml:"name"`
	Vendor    string        `yaml:"vendor"` // the customer or organisation that owns the project; empty means none
	Owner     string        `yaml:"owner"`  // who handles its findings unless a person assigns another; empty means nobody
	Envs      []Env         `yaml:"envs"`   // none means LegacyEnvs
	Techs     []ProjectTech `yaml:"techs"`
	Lockfiles []Lockfile    `yaml:"lockfiles"`
	Since     time.Time     `yaml:"since"`   // vulnerabilities published before this day are not checked
	Profile   Profile       `yaml:"profile"` // matching profile; empty takes the global one
	Update    ProjectUpdate `yaml:"update"`
	// Environments holds the differences per environment from either spelling,
	// when@<env> or the old environments: key (EnvConfig.Old says which).
	Environments map[Env]EnvConfig `yaml:"environments"`
}

// ProjectUpdate says how often a project is refreshed. The zero value is the
// default: scheduled runs include the project every global interval.
type ProjectUpdate struct {
	Auto  *bool         `yaml:"auto"`  // false: scheduled runs skip the project; a manual update still includes it; nil means true
	Every time.Duration `yaml:"every"` // how often the project is refreshed; 0 means the global interval
}

// MinEvery is the shortest period a project can ask for, and LongEvery the
// period above which a project is hardly refreshed at all.
const (
	MinEvery  = 5 * time.Minute
	LongEvery = 30 * 24 * time.Hour
)

// Span writes a period the way the configuration spells it: 5m, 1h, 90m, 48h.
func Span(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = s[:len(s)-2]
	}
	if strings.HasSuffix(s, "h0m") {
		s = s[:len(s)-2]
	}
	return s
}

var vendorSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// ValidVendor says whether v is a usable vendor name: a lowercase slug of at
// most 63 characters (letters, digits, - and _). The empty vendor is valid too.
func ValidVendor(v string) bool { return v == "" || vendorSlug.MatchString(v) }

// NoVendor is how projects without a vendor are shown and selected: vendor:-.
const NoVendor = "-"

// VendorLabel is the vendor as shown to people: NoVendor for none.
func VendorLabel(v string) string {
	if v == "" {
		return NoVendor
	}
	return v
}

// AutoUpdate is whether scheduled runs include the project.
func (p Project) AutoUpdate() bool { return p.Update.Auto == nil || *p.Update.Auto }

// Every is how often the project is refreshed: its own period, else the global interval.
func (p Project) Every(global time.Duration) time.Duration {
	if p.Update.Every > 0 {
		return p.Update.Every
	}
	return global
}

// EnvConfig is what differs in one environment from the generic configuration.
type EnvConfig struct {
	Techs   map[string]string `yaml:"techs"`   // tech name -> version there: overrides a generic tech or adds one that exists only here
	Exclude []string          `yaml:"exclude"` // generic techs that do not run here
	Image   string            `yaml:"image"`   // image tag or digest, recorded only; no registry is queried
	Owner   string            `yaml:"owner"`   // who handles the findings there, instead of the project's owner
	Old     bool              `yaml:"-"`       // written under the old environments: key
}

type ProjectTech struct {
	Name    string `yaml:"name"`
	Version string `yaml:"version"`
	Envs    []Env  `yaml:"envs"` // present only in these environments; none means all
}

// OwnerIn is who handles the project's findings in env: the environment's own
// owner, else the project's; empty when neither is set.
func (p Project) OwnerIn(env Env) string {
	if o := p.Environments[env].Owner; o != "" {
		return o
	}
	return p.Owner
}

// ValidOwner reports whether s can be an owner: a person, team or address on
// one line of at most 100 characters.
func ValidOwner(s string) bool {
	if len([]rune(s)) > 100 {
		return false
	}
	for _, r := range s {
		if r < ' ' || r == 0x7f {
			return false
		}
	}
	return true
}

// WhenPrefix starts the key of a block of differences: when@prod.
const WhenPrefix = "when@"

// keyAt is a mapping key that remembers where it was written.
type keyAt struct {
	name string
	line int
}

func (k *keyAt) UnmarshalYAML(n *yaml.Node) error {
	k.name, k.line = n.Value, n.Line
	return nil
}

var projectKeys = []string{"name", "vendor", "owner", "envs", "techs", "lockfiles", "since", "profile", "update", "environments"}

// UnmarshalYAML gathers the when@<env> blocks into Environments next to the
// old environments: map; any other unknown key stays an error.
func (p *Project) UnmarshalYAML(unmarshal func(any) error) error {
	type plain Project
	var raw struct {
		plain `yaml:",inline"`
		Rest  map[string]yaml.Node `yaml:",inline"`
	}
	var errs []string
	if err := unmarshal(&raw); err != nil {
		te, ok := err.(*yaml.TypeError)
		if !ok {
			return err
		}
		errs = append(errs, te.Errors...)
	}
	var keyed map[keyAt]yaml.Node // the same mapping again, with the line of every key
	if err := unmarshal(&keyed); err != nil {
		return err
	}
	*p = Project(raw.plain)
	for env, ec := range p.Environments {
		ec.Old = true
		p.Environments[env] = ec
	}
	keys := slices.SortedFunc(maps.Keys(keyed), func(a, b keyAt) int { return a.line - b.line })
	for _, key := range keys {
		val := keyed[key]
		if slices.Contains(projectKeys, key.name) {
			continue
		}
		name, ok := strings.CutPrefix(key.name, WhenPrefix)
		if !ok {
			errs = append(errs, fmt.Sprintf("line %d: field %s not found in type model.Project", key.line, key.name))
			continue
		}
		env := Env(name)
		if name == "" {
			errs = append(errs, fmt.Sprintf("line %d: %s needs an environment name after the @", key.line, WhenPrefix))
			continue
		}
		if _, dup := p.Environments[env]; dup {
			errs = append(errs, fmt.Sprintf("line %d: environment %s has differences under both environments: and %s%s", key.line, name, WhenPrefix, name))
			continue
		}
		var ec EnvConfig
		for j := 0; val.Kind == yaml.MappingNode && j+1 < len(val.Content); j += 2 {
			if k := val.Content[j]; k.Value != "techs" && k.Value != "exclude" && k.Value != "image" && k.Value != "owner" {
				errs = append(errs, fmt.Sprintf("line %d: field %s not found in type model.EnvConfig", k.Line, k.Value))
			}
		}
		if err := val.Decode(&ec); err != nil {
			if te, ok := err.(*yaml.TypeError); ok {
				errs = append(errs, te.Errors...)
			} else {
				return err
			}
		}
		if p.Environments == nil {
			p.Environments = map[Env]EnvConfig{}
		}
		p.Environments[env] = ec
	}
	if len(errs) > 0 {
		return &yaml.TypeError{Errors: errs}
	}
	return nil
}

// TechsIn is what runs in env: the generic techs (one with envs only where it
// names env), the env's own versions laid over them or added, then its exclusions dropped.
func (p Project) TechsIn(env Env) []ProjectTech {
	out := make([]ProjectTech, 0, len(p.Techs))
	for _, t := range p.Techs {
		if len(t.Envs) == 0 || slices.Contains(t.Envs, env) {
			out = append(out, ProjectTech{Name: t.Name, Version: t.Version})
		}
	}
	ec := p.Environments[env]
	names := make([]string, 0, len(ec.Techs))
	for n := range ec.Techs {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, name := range names {
		if i := slices.IndexFunc(out, func(t ProjectTech) bool { return strings.EqualFold(t.Name, name) }); i >= 0 {
			out[i].Version = ec.Techs[name]
		} else {
			out = append(out, ProjectTech{Name: name, Version: ec.Techs[name]})
		}
	}
	return slices.DeleteFunc(out, func(t ProjectTech) bool {
		return slices.ContainsFunc(ec.Exclude, func(x string) bool { return strings.EqualFold(x, t.Name) })
	})
}

// Lockfile is read on every run, so the tech matrix follows the repository.
type Lockfile struct {
	Type string `yaml:"type" json:"type"` // see matrix.Types(): composer, npm, go, pip, ...
	Path string `yaml:"path" json:"path"`
	Env  Env    `yaml:"env" json:"env,omitempty"` // applies to this environment only; empty means all
	// Dev includes development-only packages (composer require-dev and the
	// like) in every environment. By default they count only in development-like environments (see IsDevLike).
	Dev bool `yaml:"dev" json:"dev,omitempty"`
	// Declared is the path as the project file spells it, kept when the loader
	// turns Path into an absolute one.
	Declared string `yaml:"-" json:"-"`
}

func (p Project) EffectiveEnvs() []Env {
	if len(p.Envs) == 0 {
		return slices.Clone(LegacyEnvs)
	}
	return p.Envs
}

// Ecosystem names. Feeds, lockfiles and SBOMs all map onto these; see package ecosystem.
const (
	EcoComposer = "composer"
	EcoNPM      = "npm"
	EcoGo       = "go"
	EcoPyPI     = "pypi"
	EcoMaven    = "maven"
	EcoCPE      = "cpe" // product names from NVD, not a package manager
)

// Package is one dependency read from a lockfile or SBOM.
type Package struct {
	Name, Version, Ecosystem string
	Dev                      bool // development-only dependency
}

// ---- affected versions and fixes ----

// Applicability says whether what a project runs falls in the affected range.
type Applicability string

const (
	AppUnknown     Applicability = "unknown" // no usable range or version
	AppAffected    Applicability = "affected"
	AppNotAffected Applicability = "not_affected"
)

// Rank orders urgency: affected, then unknown, then not affected. An empty
// value (older data) counts as unknown.
func (a Applicability) Rank() int {
	switch a {
	case AppAffected:
		return 2
	case AppNotAffected:
		return 0
	}
	return 1
}

// Worse returns the more urgent of two applicabilities.
func (a Applicability) Worse(b Applicability) Applicability {
	if b.Rank() > a.Rank() {
		return b
	}
	return a
}

// Range is one span of affected versions. An empty Min or Max means unbounded,
// so the zero Range covers every version. Bounds are inclusive unless flagged.
type Range struct {
	Min     string `json:"min,omitempty"`
	Max     string `json:"max,omitempty"`
	MinExcl bool   `json:"min_excl,omitempty"`
	MaxExcl bool   `json:"max_excl,omitempty"`
}

// Affected is what a feed says is vulnerable: a package (Ecosystem composer,
// npm, ...) or a product (Ecosystem "cpe", Name "vendor:product"), lowercase.
// No Ranges means the feed gave none; the zero Range means all versions.
type Affected struct {
	Ecosystem string  `json:"ecosystem"`
	Name      string  `json:"name"`
	Ranges    []Range `json:"ranges,omitempty"`
	Fixed     string  `json:"fixed,omitempty"` // first patched version, when given
}

// FixKind says what a fix reference is.
type FixKind string

const (
	FixVersion    FixKind = "version"    // a patched version exists
	FixPatch      FixKind = "patch"      // a patch or commit is linked
	FixAdvisory   FixKind = "advisory"   // vendor advisory or release notes
	FixMitigation FixKind = "mitigation" // workaround
	FixAction     FixKind = "action"     // required action (CISA KEV)
)

// Fix is evidence that a remedy exists. Official marks vendor or authority
// sources (reviewed advisories, KEV, NVD "Vendor Advisory"), not news.
type Fix struct {
	Kind     FixKind `json:"kind"`
	Detail   string  `json:"detail,omitempty"` // version number or action text
	URL      string  `json:"url,omitempty"`
	Source   string  `json:"source"` // id of the feed that said so
	Official bool    `json:"official,omitempty"`
}

// Basis says what tied something a project runs to an advisory. It is the
// stable id of the matching rule, kept on every match so a finding knows why
// it exists and can be retired when that reason no longer holds.
type Basis string

const (
	BasisCPE     Basis = "cpe"     // the advisory's CPE product is one of the technology's CPE names
	BasisPackage Basis = "package" // the advisory's package list names the lockfile package
	BasisProduct Basis = "product" // the advisory's vendor/product name is the technology's or the package's name
	BasisTitle   Basis = "title"   // the technology's name stands in the title
	BasisText    Basis = "text"    // the name stands in the title or the summary
)

// Authoritative reports whether the basis is the source's own product
// identity. Title and text matches are weak: a mention is not an identity.
func (b Basis) Authoritative() bool { return b == BasisCPE || b == BasisPackage || b == BasisProduct }

// Profile is how much evidence a project asks for before an advisory becomes
// a finding. The empty value is ProfileBalanced.
type Profile string

const (
	ProfileStrict    Profile = "strict"    // only authoritative product identity creates findings
	ProfileBalanced  Profile = "balanced"  // text counts when the advisory carries no product identity
	ProfileDiscovery Profile = "discovery" // balanced, plus text matches still waiting for product data; weak matches are recorded, not alerted
)

// Profiles lists the valid profile names.
func Profiles() []Profile { return []Profile{ProfileStrict, ProfileBalanced, ProfileDiscovery} }

// Or returns the profile, or the fallback when it is empty.
func (p Profile) Or(fallback Profile) Profile {
	if p == "" {
		return fallback
	}
	return p
}

// Valid reports whether the profile is empty or a known name.
func (p Profile) Valid() bool { return p == "" || slices.Contains(Profiles(), p) }

// Installed is what a project runs that an item matched: a configured
// technology (Via "tech") or a lockfile package (Via "package"). Basis is why
// it matched; it is empty on findings older than match provenance.
type Installed struct {
	Name      string  `json:"name"`
	Version   string  `json:"version,omitempty"`
	Ecosystem string  `json:"ecosystem,omitempty"`
	Via       string  `json:"via"`
	Basis     []Basis `json:"basis,omitempty"`
}

// Same reports whether two entries are the same installed thing at the same
// version, whatever tied them to the advisory.
func (i Installed) Same(o Installed) bool {
	return i.Name == o.Name && i.Version == o.Version && i.Ecosystem == o.Ecosystem && i.Via == o.Via
}

// Weak reports whether every known basis is a title or text match. An entry
// without a recorded basis is not weak: nothing says it is.
func (i Installed) Weak() bool {
	for _, b := range i.Basis {
		if b.Authoritative() {
			return false
		}
	}
	return len(i.Basis) > 0
}

func (i Installed) Label() string {
	if i.Version == "" {
		return i.Name
	}
	return i.Name + "@" + i.Version
}

// KEV is CISA's Known Exploited Vulnerabilities catalog entry.
type KEV struct {
	DateAdded  time.Time `json:"date_added,omitempty"`
	DueDate    time.Time `json:"due_date,omitempty"` // CISA's remediation deadline for federal agencies
	Action     string    `json:"action,omitempty"`   // required action, plain text
	Ransomware bool      `json:"ransomware,omitempty"`
}

// EPSS is FIRST's probability that a vulnerability is exploited in the next 30 days.
type EPSS struct {
	Score      float64   `json:"score"`
	Percentile float64   `json:"percentile"`
	Date       time.Time `json:"date,omitempty"`
}

// ---- runtime data ----

// Product is a source's explicit vendor/product identity when it does not
// provide a package coordinate or CPE. Names are not inferred from prose.
type Product struct {
	Vendor string `json:"vendor,omitempty"`
	Name   string `json:"name"`
}

// Item is a normalized feed entry before deduplication.
type Item struct {
	SourceID   string
	SourceType string // the Source.Type that produced it; decides article or advisory
	URL        string
	Title      string
	Summary    string     // plain text, no markup
	IDs        []string   // CVE / GHSA ids found; first one is the primary
	Affected   []Affected // structured affected products and packages, if the feed has them
	Products   []Product  // explicit product names, without invented CPEs or ranges
	Fixes      []Fix      // remedies the feed names
	Published  time.Time
	Severity   Severity
	CVSS       float64
	KEV        *KEV // set by the CISA KEV feed
	TitleOnly  bool // tech matching ignores the summary (set from Source.MatchTitleOnly)
	// StructuredOnly: techs with CPE names ignore text and need product data (Source.MatchStructured).
	StructuredOnly bool
	// The rest of the rating next to CVSS: its version, vector and who scored (see Rating).
	CVSSVersion, CVSSVector, CVSSSource string
}

// Keys are the identities used for deduplication. Items without any
// advisory id fall back to a hash of their URL.
func (i Item) Keys() []string {
	if len(i.IDs) > 0 {
		return i.IDs
	}
	sum := sha256.Sum256([]byte(canonicalURL(i.URL)))
	return []string{"WEB-" + strings.ToUpper(hex.EncodeToString(sum[:5]))}
}

// Text is what package matching runs against.
func (i Item) Text() string { return i.Title + "\n" + i.Summary }

// TechText is what supported-tech matching runs against.
func (i Item) TechText() string {
	if i.TitleOnly {
		return i.Title
	}
	return i.Text()
}

func canonicalURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return raw
	}
	u.Fragment = ""
	u.RawQuery = ""
	u.Host = strings.TrimPrefix(strings.ToLower(u.Host), "www.")
	return strings.TrimRight(u.String(), "/")
}

var idPattern = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,}\b|\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b`)

// ExtractIDs returns advisory ids in text, upper-cased, CVEs first, no duplicates.
func ExtractIDs(text string) []string {
	var cves, others []string
	seen := map[string]bool{}
	for _, m := range idPattern.FindAllString(text, -1) {
		m = strings.ToUpper(m)
		if seen[m] {
			continue
		}
		seen[m] = true
		if strings.HasPrefix(m, "CVE-") {
			cves = append(cves, m)
		} else {
			others = append(others, m)
		}
	}
	return append(cves, others...)
}

// StripIDs removes advisory ids from text, for comparing titles by content.
func StripIDs(s string) string { return idPattern.ReplaceAllString(s, " ") }

// Validators are the HTTP cache validators for conditional GETs.
type Validators struct {
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
	// Cursor is where a source that reads a change log stopped (the CVE
	// delta log); it is not sent as an HTTP validator.
	Cursor time.Time `json:"cursor,omitzero"`
}

// FeedState is what we remember about a source between runs.
type FeedState struct {
	Validators Validators `json:"validators"`
	LastRun    time.Time  `json:"last_run"` // last successful fetch
	// Covered is the earliest start of a window this source was asked for;
	// zero when unknown. Backfill is a date the next fetch must reach back to,
	// set when a config change needs older items; a successful fetch clears it.
	Covered  time.Time `json:"covered,omitempty"`
	Backfill time.Time `json:"backfill,omitempty"`
}

// Judging records what the findings were last judged against: a hash of every
// input of the judgement, and per project enough to tell what changed.
type Judging struct {
	At       time.Time                `json:"at"`
	Hash     string                   `json:"hash"`
	Horizon  string                   `json:"horizon,omitempty"`
	Projects map[string]JudgedProject `json:"projects,omitempty"`
}

// JudgedProject is one project's part of a Judging.
type JudgedProject struct {
	Hash  string    `json:"hash"`
	Since time.Time `json:"since,omitempty"`
	Techs []string  `json:"techs,omitempty"` // lower-case names over every environment
}

// Ref kinds: news-style reports versus authoritative advisory databases.
const (
	RefArticle  = "article"
	RefAdvisory = "advisory"
)

// RefKind maps a source type to the kind of reference it produces.
func RefKind(sourceType string) string {
	switch sourceType {
	case "rss", "hn", "projectzero":
		return RefArticle
	}
	return RefAdvisory
}

// Ref links a vulnerability back to one report about it.
type Ref struct {
	Source    string    `json:"source"`
	Kind      string    `json:"kind,omitempty"` // RefArticle or RefAdvisory; empty in older data
	URL       string    `json:"url"`
	Title     string    `json:"title,omitempty"`
	Published time.Time `json:"published,omitempty"`
}

// Vulnerability is the deduplicated record. Techs is frozen at first
// evaluation: later config changes never rewrite history.
type Vulnerability struct {
	ID          string     `json:"id"`
	Aliases     []string   `json:"aliases,omitempty"`
	Title       string     `json:"title"`
	Summary     string     `json:"summary"`
	Severity    Severity   `json:"severity"`
	CVSS        float64    `json:"cvss,omitempty"`
	CVSSVersion string     `json:"cvss_version,omitempty"` // 2.0, 3.0, 3.1 or 4.0; empty when the source did not say
	CVSSVector  string     `json:"cvss_vector,omitempty"`
	CVSSSource  string     `json:"cvss_source,omitempty"` // who scored: see the Score* labels
	CVSSChecked time.Time  `json:"cvss_checked,omitzero"` // when the unrated enrichment last looked this up
	Published   time.Time  `json:"published"`
	FirstSeen   time.Time  `json:"first_seen"`
	Refs        []Ref      `json:"refs"`
	Affected    []Affected `json:"affected,omitempty"`
	Products    []Product  `json:"products,omitempty"`
	Fixes       []Fix      `json:"fixes,omitempty"`
	KEV         *KEV       `json:"kev,omitempty"`
	EPSS        *EPSS      `json:"epss,omitempty"`
	Techs       []string   `json:"techs,omitempty"` // matched at evaluation time
	ReportPath  string     `json:"report_path,omitempty"`
}

func (v *Vulnerability) Keys() []string { return append([]string{v.ID}, v.Aliases...) }

// Finding is one vulnerability affecting one project in one environment.
type Finding struct {
	VulnID  string `json:"vuln_id"`
	Project string `json:"project"`
	Env     Env    `json:"env"`
	Status  Status `json:"status"`
	Note    string `json:"note,omitempty"`
	Auto    bool   `json:"auto,omitempty"` // the status was set by cvewatch itself (project since date); a person's change clears it
	// AutoReason is why cvewatch closed it, while Auto is set; see verdict.go.
	AutoReason AutoReason    `json:"auto_reason,omitempty"`
	Matched    []string      `json:"matched"` // "php@8.2", "symfony/http-kernel@6.4.1"
	Installed  []Installed   `json:"installed,omitempty"`
	Applies    Applicability `json:"applies,omitempty"` // whether the installed version is in the affected range
	Reasons    []string      `json:"reasons,omitempty"` // why this finding exists, in plain words
	// Retired says why cvewatch itself gave up on the match while the finding
	// stayed open: it then has nothing installed and counts as not affected.
	// A match that returns clears it.
	Retired Retirement `json:"retired,omitempty"`
	Updated time.Time  `json:"updated"`
	// Pinned is when a person pinned the finding to the top of the lists, and
	// PinnedBy who; zero when it is not pinned.
	Pinned    time.Time `json:"pinned,omitzero"`
	PinnedBy  string    `json:"pinned_by,omitempty"`
	AlertedAt time.Time `json:"alerted_at,omitempty"` // legacy: first delivery; see Alerted

	// Workflow. Owner, Due and Ticket say who handles it and by when; Note is
	// the current reason or remark; Evidence and History keep the trail.
	Owner string `json:"owner,omitempty"`
	// OwnerDefault says Owner is the project's default owner, which cvewatch
	// set; a person's assignment clears it, and only then is the owner theirs.
	OwnerDefault bool          `json:"owner_default,omitempty"`
	Due          time.Time     `json:"due,omitempty"`
	Ticket       string        `json:"ticket,omitempty"` // change ticket, merge request or similar link
	Evidence     []Evidence    `json:"evidence,omitempty"`
	History      []Disposition `json:"history,omitempty"`
	// Alerted records the delivery per channel ("slack", "webhook", "email"),
	// so one failing channel does not repeat alerts on the others.
	Alerted map[string]time.Time `json:"alerted,omitempty"`
}

// Retirement is why a match no longer holds.
type Retirement string

const (
	RetiredUninstalled Retirement = "uninstalled" // what matched is no longer in the inventory
	RetiredUnmatched   Retirement = "unmatched"   // it is still installed, but the advisory no longer matches it
)

// RetireMode says who retires a match the advisory's product data disproves.
// The empty value is RetireAuto. What is no longer installed is always
// retired by the update itself: that is the inventory, not a judgement.
type RetireMode string

const (
	RetireAuto   RetireMode = "auto"   // every update retires what is disproved
	RetireManual RetireMode = "manual" // updates only say how many; `revalidate -apply` retires them
)

// Valid reports whether the mode is empty or a known name.
func (m RetireMode) Valid() bool { return m == "" || m == RetireAuto || m == RetireManual }

// WeakOnly reports whether every installed entry matched on title or text
// alone. Findings without recorded provenance are not weak.
func (f Finding) WeakOnly() bool {
	for _, in := range f.Installed {
		if !in.Weak() {
			return false
		}
	}
	return len(f.Installed) > 0
}

// Evidence is a note and link attached to a finding: an advisory, a merge
// request, a change ticket, a deployment record.
type Evidence struct {
	Time  time.Time `json:"time"`
	Actor string    `json:"actor"`
	Note  string    `json:"note,omitempty"`
	URL   string    `json:"url,omitempty"`
}

// Disposition is one entry in a finding's history: what changed, by whom, when.
type Disposition struct {
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"` // status | assign | evidence | inventory
	Status Status    `json:"status,omitempty"`
	Note   string    `json:"note,omitempty"`
	Owner  string    `json:"owner,omitempty"`
	Due    time.Time `json:"due,omitempty"`
	Ticket string    `json:"ticket,omitempty"`
	URL    string    `json:"url,omitempty"`
}

// Delivered reports whether the channel already got this finding. Findings
// delivered before channels existed count as delivered on Slack.
func (f Finding) Delivered(channel string) bool {
	if !f.Alerted[channel].IsZero() {
		return true
	}
	return channel == "slack" && !f.AlertedAt.IsZero()
}

func (f Finding) Key() string { return f.VulnID + "|" + f.Project + "|" + string(f.Env) }

// ---- health of the tool itself ----

// CycleRecord is what one refresh cycle did.
type CycleRecord struct {
	Started    time.Time `json:"started"`
	Finished   time.Time `json:"finished"`
	Items      int       `json:"items"`
	New        int       `json:"new"`
	Merged     int       `json:"merged"`
	Findings   int       `json:"findings"`
	Reconciled int       `json:"reconciled"`
	Alerted    int       `json:"alerted"`
	Digests    int       `json:"digests"`
	Failed     int       `json:"failed_sources"`
	Err        string    `json:"err,omitempty"`
}

// SourceHealth is what we know about one feed's recent attempts.
type SourceHealth struct {
	Type        string    `json:"type,omitempty"`
	LastAttempt time.Time `json:"last_attempt"`
	LastSuccess time.Time `json:"last_success,omitempty"`
	Failures    int       `json:"failures"` // consecutive failed attempts
	LastError   string    `json:"last_error,omitempty"`
	Items       int       `json:"items"`
	// FailingSince is the first attempt of the current failure streak.
	FailingSince time.Time `json:"failing_since,omitempty"`
}

// ChannelHealth is the same for a notification channel.
type ChannelHealth struct {
	LastAttempt time.Time `json:"last_attempt"`
	LastSuccess time.Time `json:"last_success,omitempty"`
	Failures    int       `json:"failures"`
	LastError   string    `json:"last_error,omitempty"`
	// FailingSince is the first attempt of the current failure streak.
	FailingSince time.Time `json:"failing_since,omitempty"`
}

// Heartbeat is written by the daemon after every cycle, so any other process
// can tell whether it is still alive and when it should run next.
type Heartbeat struct {
	Mode      string        `json:"mode"` // daemon
	Started   time.Time     `json:"started"`
	LastCycle time.Time     `json:"last_cycle"`
	NextRun   time.Time     `json:"next_run"`
	Interval  time.Duration `json:"interval"`
	PID       int           `json:"pid"`
}
