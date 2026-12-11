package nvd

import (
	"bytes"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/anchore/grype/grype/db/data"
	"github.com/anchore/grype/grype/db/internal/provider/unmarshal"
	"github.com/anchore/grype/grype/db/internal/provider/unmarshal/nvd"
	"github.com/anchore/grype/grype/db/provider"
	"github.com/anchore/grype/grype/db/provider/entry"
	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/build/transformers/internal"
	"github.com/anchore/grype/grype/db/v6/name"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/internal/log"
	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/cpe"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// excludedCPEAssigners are CNAs whose cpeApplicability is not used for CPE rows. The Linux kernel CNA
// publishes ranges that all start at the commit that introduced a bug, and they are broader than the real set.
var excludedCPEAssigners = []string{"Linux"}

func cpeApplicabilityUsable(assigner string) bool {
	return !slices.Contains(excludedCPEAssigners, assigner)
}

// the CVE 5 containers that rows come from, named in the modifications recorded on the NVD record
const (
	cnaContainer        = "cna"
	anchoreADPContainer = "anchoreadp"
)

// projection is the part of a CVE 5 record that reconciliation reads. affected is the `anchoreadp` container's
// list when the record has one and the CNA's otherwise, and the two lists are never merged. Both
// cpeApplicability values are kept because their precedence depends on the NVD record (see cpeSource). Each
// container's x_observedFixDates entries are kept with it: the entries for a CPE row come from the container that
// supplied its cpeApplicability, and the entries for a package row from the container that supplied the affected list.
type projection struct {
	id            string
	state         string
	assigner      string
	datePublished string
	dateUpdated   string
	descriptions  []unmarshal.CVE5Description
	references    []unmarshal.CVE5Reference

	affected []unmarshal.CVE5Affected
	// affectedFrom is the container affected was read from
	affectedFrom string

	cnaCPE []nvd.Configuration
	adpCPE []nvd.Configuration

	// suppression is the `anchoreadp` container's; when enabled the CVE gets no rows from any source
	suppression unmarshal.CVE5Suppression

	affectedDates []unmarshal.CVE5ObservedFixDate
	cnaDates      []unmarshal.CVE5ObservedFixDate
	adpDates      []unmarshal.CVE5ObservedFixDate
}

func project(r unmarshal.CVE5Record) projection {
	cna := r.Containers.CNA
	p := projection{
		id:            r.CVEMetadata.CVEID,
		state:         r.CVEMetadata.State,
		assigner:      r.CVEMetadata.AssignerShortName,
		datePublished: r.CVEMetadata.DatePublished,
		dateUpdated:   r.CVEMetadata.DateUpdated,
		descriptions:  cna.Descriptions,
		references:    cna.References,
		affected:      cna.Affected,
		affectedFrom:  cnaContainer,
		cnaCPE:        cna.CPEApplicability,

		affectedDates: cna.ObservedFixDates,
		cnaDates:      cna.ObservedFixDates,
	}
	if adp := r.AnchoreADP(); adp != nil {
		p.adpCPE = adp.CPEApplicability
		p.suppression = adp.XAnchore.Suppression
		p.adpDates = adp.ObservedFixDates
		if len(adp.Affected) > 0 {
			p.affected = adp.Affected
			p.affectedFrom = anchoreADPContainer
			p.affectedDates = adp.ObservedFixDates
		}
	}
	return p
}

// cpeContainer is the container cpeSource reads.
func (p projection) cpeContainer() string {
	if len(p.adpCPE) > 0 {
		return anchoreADPContainer
	}
	return cnaContainer
}

// modifications returns one modification for each container with changes, the CNA's first, linking the record that
// container's data came from: the cve.org record for the CNA, and the enriched dataset's file for `anchoreadp`.
func (p projection) modifications(changes map[string][]string) []db.Modification {
	var mods []db.Modification
	for _, c := range []string{cnaContainer, anchoreADPContainer} {
		if len(changes[c]) == 0 {
			continue
		}
		url := cveRecordURL(p.id)
		if c == anchoreADPContainer {
			url = enrichedRecordURL(p.id)
		}
		mods = append(mods, db.Modification{URL: url, Changes: changes[c]})
	}
	return mods
}

func cveRecordURL(id string) string {
	return "https://www.cve.org/CVERecord?id=" + id
}

// enrichedRecordURL is the file the enriched dataset publishes a CVE's record in, under data/<year>/<sequence / 1000>/.
// An ID it cannot read gets the cve.org record instead.
func enrichedRecordURL(id string) string {
	parts := strings.Split(id, "-")
	if len(parts) != 3 {
		return cveRecordURL(id)
	}
	seq, err := strconv.Atoi(parts[2])
	if err != nil {
		return cveRecordURL(id)
	}
	return fmt.Sprintf("https://github.com/anchore/dataset-security-cve5-enriched/blob/main/data/%s/%d/%s.json", parts[1], seq/1000, id)
}

// cpeSource returns the cpeApplicability that supplies CPE rows from the CVE 5 record: the `anchoreadp` container's
// when it has one, which can also win over NVD configurations (see adpReplaces), else the CNA's unless its assigner is
// excluded. The CNA's matches that state no version range or bound the range by a commit hash are dropped, since
// neither says which released versions are affected. A match with a versionEndExcluding carries the date of the
// entry of its container's x_observedFixDates that names its criteria and that bound, so the fix inferred from the
// bound is dated.
func (p projection) cpeSource() []nvd.Configuration {
	if len(p.adpCPE) > 0 {
		return withObservedFixDates(p.adpCPE, p.adpDates)
	}
	if !cpeApplicabilityUsable(p.assigner) {
		return nil
	}
	return withObservedFixDates(filterCNAConfigurations(p.id, p.cnaCPE), p.cnaDates)
}

// withObservedFixDates returns cfgs with each vulnerable match's Fix set from the entry whose criteria and fixVersion
// are the match's and its versionEndExcluding. A match with no entry keeps no Fix. cfgs is never modified, since the
// index holds it for the NVD record that takes it.
func withObservedFixDates(cfgs []nvd.Configuration, dates []unmarshal.CVE5ObservedFixDate) []nvd.Configuration {
	if len(dates) == 0 {
		return cfgs
	}
	return withVulnerableMatches(cfgs, func(m *nvd.CpeMatch) {
		if m.VersionEndExcluding == nil {
			return
		}
		for _, d := range dates {
			if d.Criteria == m.Criteria && d.FixVersion == *m.VersionEndExcluding {
				m.Fix = &nvd.FixInfo{Version: d.FixVersion, Date: d.Date, Kind: d.Kind}
				return
			}
		}
	})
}

// withEarlierNVDFixDates returns the `anchoreadp` matches that replace nvdConfigurations with each fix taking the date
// of the NVD match with the same vendor, product and fix version when that one is earlier, where no date counts as the
// latest. Both record when the same fix was first observed, and the nvd provider's history is older than the cve5
// provider's. Other CPE fields such as target_sw are not compared. adp is never modified.
func withEarlierNVDFixDates(adp, nvdConfigurations []nvd.Configuration) []nvd.Configuration {
	earliest := make(map[fixKey]nvd.FixInfo)
	for _, cfg := range nvdConfigurations {
		for _, n := range cfg.Nodes {
			for _, m := range n.CpeMatch {
				if !m.Vulnerable || m.Fix == nil || m.Fix.Date == "" {
					continue
				}
				k, ok := newFixKey(m.Criteria, m.Fix.Version)
				if !ok {
					continue
				}
				if e, seen := earliest[k]; !seen || dateBefore(m.Fix.Date, e.Date) {
					earliest[k] = *m.Fix
				}
			}
		}
	}
	if len(earliest) == 0 {
		return adp
	}
	return withVulnerableMatches(adp, func(m *nvd.CpeMatch) {
		if m.VersionEndExcluding == nil {
			return
		}
		k, ok := newFixKey(m.Criteria, *m.VersionEndExcluding)
		if !ok {
			return
		}
		e, ok := earliest[k]
		if !ok || (m.Fix != nil && !dateBefore(e.Date, m.Fix.Date)) {
			return
		}
		e.Version = *m.VersionEndExcluding
		m.Fix = &e
	})
}

// fixKey is a fix version of a CPE's vendor and product, lowercased.
type fixKey struct {
	vendor, product, fixVersion string
}

func newFixKey(criteria, fixVersion string) (fixKey, bool) {
	attrs, err := cpe.NewAttributes(criteria)
	if err != nil {
		return fixKey{}, false
	}
	return fixKey{strings.ToLower(attrs.Vendor), strings.ToLower(attrs.Product), fixVersion}, true
}

// dateBefore reports whether date a is set and date b is not, or is later.
func dateBefore(a, b string) bool {
	ta, tb := internal.ParseTime(a), internal.ParseTime(b)
	return ta != nil && (tb == nil || ta.Before(*tb))
}

// withVulnerableMatches returns a copy of cfgs with f applied to each vulnerable match. cfgs is never modified, since
// the index holds it for the NVD record that takes it.
func withVulnerableMatches(cfgs []nvd.Configuration, f func(*nvd.CpeMatch)) []nvd.Configuration {
	out := slices.Clone(cfgs)
	for i := range out {
		out[i].Nodes = slices.Clone(out[i].Nodes)
		for j := range out[i].Nodes {
			out[i].Nodes[j].CpeMatch = slices.Clone(out[i].Nodes[j].CpeMatch)
			for k := range out[i].Nodes[j].CpeMatch {
				if m := &out[i].Nodes[j].CpeMatch[k]; m.Vulnerable {
					f(m)
				}
			}
		}
	}
	return out
}

// observedFixDatesFor returns the entries that name an affected entry, by its packageURL as stated or, when it has
// none, by its collectionURL and packageName. An affected entry with neither has no entries.
func observedFixDatesFor(a unmarshal.CVE5Affected, dates []unmarshal.CVE5ObservedFixDate) []unmarshal.CVE5ObservedFixDate {
	var out []unmarshal.CVE5ObservedFixDate
	for _, d := range dates {
		switch {
		case a.PackageURL != "":
			if d.PackageURL == a.PackageURL {
				out = append(out, d)
			}
		case a.PackageName != "":
			if d.PackageURL == "" && d.CollectionURL == a.CollectionURL && d.PackageName == a.PackageName {
				out = append(out, d)
			}
		}
	}
	return out
}

// observedFixDetail is the availability of the first entry for a fix version, or nil when there is none.
func observedFixDetail(dates []unmarshal.CVE5ObservedFixDate, fixVersion string) *db.FixDetail {
	for _, d := range dates {
		if d.FixVersion == fixVersion {
			return &db.FixDetail{Available: &db.FixAvailability{Date: internal.ParseTime(d.Date), Kind: d.Kind}}
		}
	}
	return nil
}

// adpReplaces reports whether the `anchoreadp` cpeApplicability supplies CPE rows in place of the NVD configurations.
// It does only when the vulnerable matches differ: equal ones state the same affected versions, and NVD's also carry
// the running-on nodes that become platform qualifiers and NVD's fix dates. Nor does it when a vulnerable match has a
// bound cnaBoundReason refuses, since such a bound becomes a constraint that may match nothing it states; that case is
// logged so the entry can be corrected. The bound check runs only on differing matches, so a bound NVD states too
// changes no row and is not logged.
func (p projection) adpReplaces(nvdConfigurations []nvd.Configuration) bool {
	if len(p.adpCPE) == 0 || !vulnerableMatchesDiffer(nvdConfigurations, p.adpCPE) {
		return false
	}
	if bound, reason, refused := refusedBounds(p.adpCPE); refused > 0 {
		log.WithFields("cve", p.id, "bound", bound, "reason", reason, "refused", refused).
			Warn("keeping NVD configurations: an anchoreadp CPE bound cannot be used")
		return false
	}
	return true
}

// refusedBounds returns the first bound of a vulnerable match that cnaBoundReason refuses, its reason, and how many
// such bounds the configurations hold.
func refusedBounds(cfgs []nvd.Configuration) (first, reason string, refused int) {
	for _, cfg := range cfgs {
		for _, n := range cfg.Nodes {
			for _, m := range n.CpeMatch {
				if !m.Vulnerable {
					continue
				}
				for _, b := range setBounds(m) {
					r := cnaBoundReason(b)
					if r == "" {
						continue
					}
					if refused == 0 {
						first, reason = b, r
					}
					refused++
				}
			}
		}
	}
	return first, reason, refused
}

// setBounds returns a match's version bounds that are present and not empty.
func setBounds(m nvd.CpeMatch) []string {
	var out []string
	for _, b := range []*string{m.VersionStartIncluding, m.VersionStartExcluding, m.VersionEndIncluding, m.VersionEndExcluding} {
		if b != nil && *b != "" {
			out = append(out, *b)
		}
	}
	return out
}

// cpeMatchKey is a vulnerable match as vulnerableMatchesDiffer compares it, an absent bound reading as empty.
type cpeMatchKey struct {
	criteria, startIncluding, startExcluding, endIncluding, endExcluding string
}

// vulnerableMatchesDiffer reports whether two configuration lists hold different sets of vulnerable matches, each
// taken as its criteria and four version bounds. Non-vulnerable matches and the AND (running-on) structure are not
// compared, so two lists whose rows differ only through that structure count as the same.
func vulnerableMatchesDiffer(a, b []nvd.Configuration) bool {
	return !maps.Equal(vulnerableMatchKeys(a), vulnerableMatchKeys(b))
}

func vulnerableMatchKeys(cfgs []nvd.Configuration) map[cpeMatchKey]bool {
	str := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	keys := make(map[cpeMatchKey]bool)
	for _, cfg := range cfgs {
		for _, n := range cfg.Nodes {
			for _, m := range n.CpeMatch {
				if m.Vulnerable {
					keys[cpeMatchKey{m.Criteria, str(m.VersionStartIncluding), str(m.VersionStartExcluding), str(m.VersionEndIncluding), str(m.VersionEndExcluding)}] = true
				}
			}
		}
	}
	return keys
}

// commitHashBound is a git commit hash, which orders against no release version. A run of digits only is more
// likely a date or a version, so cnaBoundReason excludes the all-digits case.
var commitHashBound = regexp.MustCompile(`(?i)^[0-9a-f]{7,64}$`)

// boundCharacters are the characters a usable version bound is made of: letters, digits and ". _ + -". Anything else,
// "/" included, is refused. The constraint parser reads some others as syntax (quotes are stripped, "~ ^ !" are
// operators in lenient formats), and lenient formats accept any rune, so a bound outside this set could admit versions
// it does not state.
var boundCharacters = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]*$`)

// cnaBoundReason is why a version bound from CNA data cannot be used, or empty when it can. Every bound on both the
// package path and the CPE path goes through it, so neither path keeps a bound the other refuses. On the package
// path a whole "*" upper bound is read by the caller and never reaches this check; on the CPE path it is rejected
// here as a non-version character. An "n/a" lower bound is a placeholder on both paths and never reaches it.
func cnaBoundReason(v string) string {
	switch {
	case commitHashBound.MatchString(v) && strings.Trim(v, "0123456789") != "":
		return "version bound is a commit hash"
	case !boundCharacters.MatchString(v):
		return "version bound holds characters other than letters, digits and . _ + -"
	case strings.IndexFunc(v, unicode.IsDigit) < 0:
		// free text such as "unspecified" names no version
		return "version bound is free text"
	}
	return ""
}

// cnaLowerBound reports whether a lower bound is a placeholder for "from the beginning", or why it cannot be used.
// "n/a" is a placeholder, and so is a usable bound with no digit other than 0, such as "0.0.0", "v0", "0-0" or
// "0.dev0", or one that compares equal to 0 in the format. The digit rule does not depend on the format, since maven
// and the fuzzy comparison order some zero forms above 0. A bound that sorts below 0 with a nonzero digit, such as a
// Go pseudo-version "0.0.0-20220524220425-1d687d428aca", is a real lower bound.
func cnaLowerBound(lower string, format version.Format) (bool, string) {
	if strings.EqualFold(lower, "n/a") {
		return true, ""
	}
	if reason := cnaBoundReason(lower); reason != "" {
		return false, reason
	}
	if strings.IndexFunc(lower, func(r rune) bool { return r >= '1' && r <= '9' }) < 0 {
		return true, ""
	}
	cmp, err := version.New(lower, format).Compare(version.New("0", format))
	return err == nil && cmp == 0, ""
}

// filterCNAConfigurations drops each vulnerable match that cnaMatch rejects, then each configuration that lost a
// match and has no vulnerable match left. Configurations the filter does not touch are kept as is.
func filterCNAConfigurations(cve string, cfgs []nvd.Configuration) []nvd.Configuration {
	var out []nvd.Configuration
	for _, cfg := range cfgs {
		changed := false
		kept := cfg
		kept.Nodes = nil
		hasVulnerable := false
		for _, node := range cfg.Nodes {
			n := node
			n.CpeMatch = nil
			for _, m := range node.CpeMatch {
				km, reason := cnaMatch(m)
				if reason != "" {
					log.WithFields("cve", cve, "criteria", m.Criteria, "reason", reason).Debug("skipping CNA CPE match")
					changed = true
					continue
				}
				changed = changed || km != m
				hasVulnerable = hasVulnerable || km.Vulnerable
				n.CpeMatch = append(n.CpeMatch, km)
			}
			if len(n.CpeMatch) > 0 {
				kept.Nodes = append(kept.Nodes, n)
			}
		}
		switch {
		case !changed:
			out = append(out, cfg)
		case hasVulnerable:
			out = append(out, kept)
		}
	}
	return out
}

// cnaMatch returns a vulnerable match with a placeholder start bound removed, or why the match cannot supply a CPE
// row. The placeholder rule is the package path's (cnaLowerBound), in the format of the CPE's target software.
func cnaMatch(m nvd.CpeMatch) (nvd.CpeMatch, string) {
	if !m.Vulnerable {
		return m, ""
	}

	// the parsed attributes hold the any-version wildcard "*" as an empty version
	attrs, attrsErr := cpe.NewAttributes(m.Criteria)
	format := version.ParseFormat(getVersionFormat(attrs, nil))
	for _, start := range []**string{&m.VersionStartIncluding, &m.VersionStartExcluding} {
		if *start == nil || **start == "" {
			continue
		}
		placeholder, reason := cnaLowerBound(**start, format)
		if reason != "" {
			return m, reason
		}
		if placeholder {
			*start = nil
		}
	}

	hasBound := false
	for _, b := range []*string{m.VersionStartIncluding, m.VersionStartExcluding, m.VersionEndIncluding, m.VersionEndExcluding} {
		if b == nil || *b == "" {
			continue
		}
		hasBound = true
		if reason := cnaBoundReason(*b); reason != "" {
			return m, reason
		}
	}

	if !hasBound && attrsErr == nil && (attrs.Version == "" || attrs.Version == "-") {
		return m, "no version range"
	}
	return m, ""
}

// Index holds the CNA data of CVE 5 records, keyed by lowercased CVE ID, for the NVD transformer to look up. One
// Index serves one sequential build: take changes it and leftovers depends on every prior take, so it is not safe
// for concurrent use.
type Index struct {
	records map[string]projection
	// count is the number of results read, and decoded the number of records with a CVE ID that decoded under a
	// supported schema, whether or not they were kept
	count   int
	decoded int
}

// cve5SchemaVersion is the schema file of a supported `cve5` result, major version 5, matched the way the
// processors' IsSupported reads a schema URL.
var cve5SchemaVersion = regexp.MustCompile(`schema[-_]5\.\d+\.\d+\.json`)

func cve5SchemaSupported(schemaURL string) bool {
	return strings.Contains(schemaURL, "/cve5/") && cve5SchemaVersion.MatchString(schemaURL)
}

// NewIndex reads every record from the `cve5` provider's openers. It keeps a record when either container has
// cpeApplicability, the selected affected list has an entry with a packageURL or collectionURL, or the `anchoreadp`
// container suppresses the CVE, since nothing else is read later.
// A result that fails to decode, declares an unsupported schema or holds no CVE ID is skipped and counted, and the
// counts are logged once. It is an error when no result was read, when no record decoded, or when no record was kept,
// since a schema change that breaks decoding would otherwise build a database with no CNA data.
func NewIndex(openers <-chan entry.Opener) (*Index, error) {
	idx := &Index{records: make(map[string]projection)}
	var undecodable, unsupported, noID int

	for opener := range openers {
		idx.count++

		f, err := opener.Open()
		if err != nil {
			return nil, fmt.Errorf("failed to open cache entry %q: %w", opener.String(), err)
		}
		envelope, err := unmarshal.Envelope(f)
		_ = f.Close()
		if err != nil {
			log.WithFields("record", opener.String(), "error", err).Debug("unable to decode CVE 5 record (skipping)")
			undecodable++
			continue
		}
		if !cve5SchemaSupported(envelope.Schema) {
			log.WithFields("record", envelope.Identifier, "schema", envelope.Schema).Debug("unsupported CVE 5 record schema (skipping)")
			unsupported++
			continue
		}

		records, err := unmarshal.CVE5Entries(bytes.NewReader(envelope.Item))
		if err != nil {
			log.WithFields("record", envelope.Identifier, "error", err).Debug("unable to decode CVE 5 record (skipping)")
			undecodable++
			continue
		}

		for _, r := range records {
			// unknown fields decode silently, so a renamed cveMetadata or containers key leaves an empty record
			if r.IsEmpty() {
				log.WithFields("record", envelope.Identifier).Debug("CVE 5 record has no CVE ID (skipping)")
				noID++
				continue
			}
			idx.decoded++
			idx.add(r)
		}
	}

	if undecodable+unsupported+noID > 0 {
		log.WithFields("undecodable", undecodable, "unsupported schema", unsupported, "no CVE ID", noID).Warn("skipped CVE 5 records")
	}

	switch {
	case idx.count == 0:
		return nil, fmt.Errorf("no records to read")
	case idx.decoded == 0:
		return nil, fmt.Errorf("none of the %d records decode under a supported schema", idx.count)
	case len(idx.records) == 0:
		return nil, fmt.Errorf("none of the %d decoded records has CNA data", idx.decoded)
	}

	log.WithFields("records", idx.count, "decoded", idx.decoded, "kept", len(idx.records)).Debug("read CVE 5 records for CNA reconciliation")
	return idx, nil
}

func (i *Index) add(r unmarshal.CVE5Record) {
	key := strings.ToLower(r.CVEMetadata.CVEID)

	if _, exists := i.records[key]; exists {
		log.WithFields("cve", r.CVEMetadata.CVEID).Warn("duplicate CVE 5 record (keeping the later one)")
		delete(i.records, key)
	}

	if p := project(r); p.hasData() {
		i.records[key] = p
	}
}

func (p projection) hasData() bool {
	// a suppressed record yields no rows, but is kept so the NVD record can drop its own
	if p.suppression.Enabled || len(p.cnaCPE) > 0 || len(p.adpCPE) > 0 {
		return true
	}
	for _, a := range p.affected {
		if a.PackageURL != "" || a.CollectionURL != "" {
			return true
		}
	}
	return false
}

// take returns the record for a CVE ID and removes it from the index, so neither leftovers nor a later take returns
// it and the index holds only what is still needed.
func (i *Index) take(id string) (projection, bool) {
	key := strings.ToLower(id)
	r, ok := i.records[key]
	delete(i.records, key)
	return r, ok
}

// leftovers returns the projections of published records that take has not returned, sorted by CVE ID.
func (i *Index) leftovers() []projection {
	var keys []string
	for key, r := range i.records {
		if r.state != "PUBLISHED" {
			continue
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)

	out := make([]projection, 0, len(keys))
	for _, key := range keys {
		out = append(out, i.records[key])
	}
	return out
}

// WriteLeftovers writes the CVEs that have a CVE 5 record and no NVD record, under the `nvd` provider. It writes only
// what the transformer has not taken, so it runs after every NVD record has been transformed.
func (i *Index) WriteLeftovers(cfg Config, state provider.State, w data.Writer) error {
	for _, record := range i.leftovers() {
		entries := transformCVE5Only(cfg, record, state)
		if len(entries) == 0 {
			continue
		}
		if err := w.Write(entries...); err != nil {
			return fmt.Errorf("failed to write CVE 5 record %q to the DB: %w", record.id, err)
		}
	}
	return nil
}

// cnaRegistryHosts maps a purl type to the registry hosts that identify it in a collectionURL. An entry with a
// path (wordpress.org/plugins) also needs the URL path to start with it. This is the table in the
// cna-reconciliation spec's supported-ecosystems requirement.
var cnaRegistryHosts = map[string][]string{
	packageurl.TypeMaven:    {"repo.maven.apache.org", "repo1.maven.org", "central.sonatype.com", "search.maven.org"},
	packageurl.TypePyPi:     {"pypi.org", "pypi.python.org"},
	packageurl.TypeNPM:      {"registry.npmjs.org", "www.npmjs.com", "npmjs.com"},
	packageurl.TypeGolang:   {"pkg.go.dev", "proxy.golang.org"},
	packageurl.TypeCargo:    {"crates.io"},
	packageurl.TypeGem:      {"rubygems.org"},
	packageurl.TypeComposer: {"packagist.org"},
	packageurl.TypeNuget:    {"www.nuget.org", "nuget.org"},
	packageurl.TypeHex:      {"hex.pm", "repo.hex.pm"},
	packageurl.TypePub:      nil,
	packageurl.TypeSwift:    nil,
	"wordpress-plugin":      {"wordpress.org/plugins"},
}

// withCNAPackages splits the handles the CPE package lookup made into the ones kept beside the CNA package handles and
// the ones dropped, dropping a lookup handle only when every one of its ranges is also a range the CNA states for the
// same package. A lookup handle with any other range is kept beside the CNA's, so NVD's analysed ranges still match
// where the CNA's are narrower or differ.
// The CNA rows take the lookup row's fix dates where they are earlier, see keepEarlierFixDates.
// It also returns a line for each package added and each lookup row dropped, naming container as the source. The
// added line carries the CNA ranges when a lookup row for the package is kept, so the two rows can be told apart.
func withCNAPackages(lookup, cna []db.AffectedPackageHandle, container string) (kept, dropped []db.AffectedPackageHandle, changes []string) {
	// the CNA can name a package in more than one entry, each giving its own handle
	named := make(map[string][]*db.PackageBlob, len(cna))
	for _, h := range cna {
		key := packageLabel(h)
		named[key] = append(named[key], h.BlobValue)
	}
	var droppedLines []string
	keptLookup := make(map[string]bool)
	for _, h := range lookup {
		key := packageLabel(h)
		blobs, ok := named[key]
		for _, blob := range blobs {
			keepEarlierFixDates(blob, h.BlobValue)
		}
		if ok && rangesStated(h.BlobValue, blobs) {
			droppedLines = append(droppedLines, fmt.Sprintf("dropped CPE lookup package %s: %s affected[] states the same ranges", key, container))
			dropped = append(dropped, h)
			continue
		}
		keptLookup[key] = true
		kept = append(kept, h)
	}

	// a package the CNA names twice, or two lookup rows for one package, would repeat a line
	add := func(line string) {
		if !slices.Contains(changes, line) {
			changes = append(changes, line)
		}
	}
	for _, h := range cna {
		key := packageLabel(h)
		line := fmt.Sprintf("added package %s from %s affected[]", key, container)
		if keptLookup[key] && h.BlobValue != nil {
			var ranges []string
			for _, r := range h.BlobValue.Ranges {
				ranges = append(ranges, strconv.Quote(r.Version.Constraint))
			}
			line += " with ranges " + strings.Join(ranges, ", ")
		}
		add(line)
	}
	for _, line := range droppedLines {
		add(line)
	}
	return kept, dropped, changes
}

// splitCNAPackages runs withCNAPackages and returns the lookup handles to write as they are and the handles to write as
// transformers.CNAAffectedPackage, which the nvd package merge may drop. The dropped lookup handles are returned by
// package label as restated, so they can ride on the CNA rows and be written back if the merge drops those. When
// fromCNA is set the lookup handles were built from the CNA's own cpeApplicability, so they are returned with the CNA
// handles and nothing is restated.
func splitCNAPackages(lookup, cna []db.AffectedPackageHandle, container string, fromCNA bool) (kept, added []db.AffectedPackageHandle, restated map[string][]db.AffectedPackageHandle, changes []string) {
	kept, dropped, changes := withCNAPackages(lookup, cna, container)
	if fromCNA {
		return nil, append(kept, cna...), nil, changes
	}
	restated = make(map[string][]db.AffectedPackageHandle)
	for _, h := range dropped {
		restated[packageLabel(h)] = append(restated[packageLabel(h)], h)
	}
	return kept, cna, restated, changes
}

// packageLabel names a handle's package as <ecosystem>:<name>, as the modification lines do.
func packageLabel(h db.AffectedPackageHandle) string {
	return h.Package.Ecosystem + ":" + h.Package.Name
}

// rangesStated reports whether every range constraint in lookup is also a constraint in one of the CNA blobs. The
// comparison is by constraint text, so a lookup range the CNA states in other words is kept as a duplicate row.
func rangesStated(lookup *db.PackageBlob, cna []*db.PackageBlob) bool {
	if lookup == nil {
		return true
	}
	stated := make(map[string]bool)
	for _, b := range cna {
		if b == nil {
			continue
		}
		for _, r := range b.Ranges {
			stated[r.Version.Constraint] = true
		}
	}
	for _, r := range lookup.Ranges {
		if !stated[r.Version.Constraint] {
			return false
		}
	}
	return true
}

// keepEarlierFixDates gives each fixed range in cna the fix availability of the range in lookup with the same fix
// version when that one is earlier, where no date counts as the latest. A lookup row's date was first observed by the
// nvd provider, whose history is older than the cve5 provider's, so the same fix can carry an earlier date there.
func keepEarlierFixDates(cna, lookup *db.PackageBlob) {
	if cna == nil || lookup == nil {
		return
	}
	for _, c := range cna.Ranges {
		if c.Fix == nil {
			continue
		}
		for _, l := range lookup.Ranges {
			if l.Fix == nil || l.Fix.Version != c.Fix.Version || !availableBefore(l.Fix.Detail, c.Fix.Detail) {
				continue
			}
			if c.Fix.Detail == nil {
				c.Fix.Detail = &db.FixDetail{}
			}
			c.Fix.Detail.Available = l.Fix.Detail.Available
		}
	}
}

// availableBefore reports whether a has a fix date and b has none or a later one.
func availableBefore(a, b *db.FixDetail) bool {
	if a == nil || a.Available == nil || a.Available.Date == nil {
		return false
	}
	if b == nil || b.Available == nil || b.Available.Date == nil {
		return true
	}
	return a.Available.Date.Before(*b.Available.Date)
}

// cnaPackageHandles returns one affected package handle for each affected[] entry that names a package in a
// supported ecosystem and has at least one range that is no broader than the entry states. An entry that cannot be
// used is skipped with a debug log, never an error.
func cnaPackageHandles(p projection) []db.AffectedPackageHandle {
	cve := p.id

	var handles []db.AffectedPackageHandle
	for _, a := range p.affected {
		purl, ok := cnaPackageIdentity(a)
		if !ok {
			continue
		}

		if a.DefaultStatus == "affected" {
			// the affected set is everything outside the unaffected items, which ranges from affected items cannot express
			log.WithFields("cve", cve, "package", purl.Name).Debug("skipping CNA entry: defaultStatus is affected")
			continue
		}

		ranges := cnaRanges(cve, purl.Type, a.Versions, observedFixDatesFor(a, p.affectedDates))
		if len(ranges) == 0 {
			log.WithFields("cve", cve, "package", purl.Name).Debug("skipping CNA entry: no usable range")
			continue
		}

		pkgType := syftPkg.TypeByName(purl.Type)
		handles = append(handles, db.AffectedPackageHandle{
			Package: &db.Package{
				Name:      name.Normalize(internal.PackageNameFromPURL(purl), pkgType),
				Ecosystem: string(pkgType),
			},
			BlobValue: &db.PackageBlob{
				CVEs:   []string{cve},
				Ranges: ranges,
			},
		})
	}
	return handles
}

// cnaPackageIdentity finds the package an affected[] entry names. A purl whose type is supported wins over the
// collectionURL and packageName. Otherwise a packageName on a supported registry host is used.
func cnaPackageIdentity(a unmarshal.CVE5Affected) (*packageurl.PackageURL, bool) {
	if a.PackageURL != "" {
		purl, err := packageurl.FromString(a.PackageURL)
		// a swift purl without a version is rejected by the parser, but its type and name are still set
		if err != nil && purl.Type != packageurl.TypeSwift {
			purl = packageurl.PackageURL{}
		}
		if _, supported := cnaRegistryHosts[purl.Type]; supported && purl.Name != "" {
			// a maven purl without a group names no package a GitHub advisory could also name
			if purl.Type == packageurl.TypeMaven && purl.Namespace == "" {
				return nil, false
			}
			return &purl, true
		}
	}

	if a.PackageName == "" {
		return nil, false
	}

	purlType, ok := cnaTypeFromCollectionURL(a.CollectionURL)
	if !ok {
		return nil, false
	}

	purl := packageurl.PackageURL{Type: purlType, Name: a.PackageName}
	if purlType == packageurl.TypeMaven {
		group, artifact, found := strings.Cut(a.PackageName, ":")
		if !found || group == "" || artifact == "" || strings.Contains(artifact, ":") {
			return nil, false
		}
		purl.Namespace, purl.Name = group, artifact
	}
	return &purl, true
}

// cnaTypeFromCollectionURL matches a collectionURL to a purl type, ignoring scheme, host case and any path after
// the host except where the table names one.
func cnaTypeFromCollectionURL(collectionURL string) (string, bool) {
	if collectionURL == "" {
		return "", false
	}
	if !strings.Contains(collectionURL, "://") {
		collectionURL = "https://" + collectionURL
	}
	u, err := url.Parse(collectionURL)
	if err != nil {
		return "", false
	}

	host := strings.ToLower(u.Hostname())
	for purlType, hosts := range cnaRegistryHosts {
		for _, h := range hosts {
			h, pathPrefix, _ := strings.Cut(h, "/")
			if host == h && (pathPrefix == "" || strings.HasPrefix(u.Path, "/"+pathPrefix)) {
				return purlType, true
			}
		}
	}
	return "", false
}

// cnaRanges maps each version item to at most one range. See the cna-reconciliation spec's
// ranges-no-broader-than-stated requirement: an item that cannot be expressed without admitting versions the
// CNA did not mark affected is dropped, and the other items are kept. dates are the observed fix dates of the
// affected entry the items belong to.
func cnaRanges(cve, purlType string, items []unmarshal.CVE5Version, dates []unmarshal.CVE5ObservedFixDate) []db.Range {
	var ranges []db.Range
	for _, item := range items {
		r, reason := cnaRange(purlType, item, dates)
		if r == nil {
			if reason != "" {
				log.WithFields("cve", cve, "version", item.Version, "reason", reason).Debug("skipping CNA version item")
			}
			continue
		}
		ranges = append(ranges, *r)
	}
	return ranges
}

func cnaRange(purlType string, item unmarshal.CVE5Version, dates []unmarshal.CVE5ObservedFixDate) (*db.Range, string) {
	if item.Status != "affected" {
		return nil, ""
	}

	lower, upper := item.Version, item.LessThan
	inclusive := false
	switch {
	case item.LessThan != "" && item.LessThanOrEqual != "":
		return nil, "both lessThan and lessThanOrEqual are set"
	case item.LessThanOrEqual != "":
		upper, inclusive = item.LessThanOrEqual, true
	}

	if lower == "" {
		return nil, "no version"
	}

	format := version.ParseFormat(purlType)
	placeholder, reason := cnaLowerBound(lower, format)
	if reason != "" {
		return nil, reason
	}
	if upper != "" && upper != "*" {
		if reason := cnaBoundReason(upper); reason != "" {
			return nil, reason
		}
	}
	for _, c := range item.Changes {
		if reason := cnaBoundReason(c.At); reason != "" {
			return nil, "change: " + reason
		}
	}

	var constraint string
	switch {
	case placeholder && (upper == "" || upper == "*"):
		return nil, "no bound on either side"
	case placeholder && inclusive:
		constraint = "<= " + upper
	case placeholder:
		constraint = "< " + upper
	case upper == "*":
		constraint = ">= " + lower
	case upper == "":
		constraint = "= " + lower
	case inclusive:
		constraint = fmt.Sprintf(">= %s, <= %s", lower, upper)
	default:
		constraint = fmt.Sprintf(">= %s, < %s", lower, upper)
	}

	bound := upper
	if bound == "" {
		bound = lower
	}
	if reason := cnaChangeInsideRange(item.Changes, bound, inclusive, format); reason != "" {
		return nil, reason
	}

	v := db.Version{Type: purlType, Constraint: constraint}
	if err := internal.ValidateAffectedVersion(v); err != nil {
		return nil, fmt.Sprintf("constraint does not validate: %v", err)
	}

	r := &db.Range{Version: v}
	if upper != "" && upper != "*" && !inclusive {
		r.Fix = &db.Fix{Version: upper, State: db.FixedStatus, Detail: observedFixDetail(dates, upper)}
	}
	return r, ""
}

// cnaChangeInsideRange reports why a change makes the range cover versions the item does not mark affected. A change
// at an inclusive upper bound is inside it, since the range admits the bound itself.
func cnaChangeInsideRange(changes []unmarshal.CVE5Change, bound string, inclusive bool, format version.Format) string {
	if bound == "*" && len(changes) > 0 {
		return "changes with no upper bound"
	}
	for _, c := range changes {
		cmp, err := version.New(c.At, format).Compare(version.New(bound, format))
		if err != nil || cmp < 0 || (inclusive && cmp == 0) {
			return "change inside the range"
		}
	}
	return ""
}
