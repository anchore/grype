package nvd

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/scylladb/go-set/strset"

	"github.com/anchore/grype/grype/db/data"
	"github.com/anchore/grype/grype/db/internal/provider/unmarshal"
	"github.com/anchore/grype/grype/db/internal/provider/unmarshal/nvd"
	"github.com/anchore/grype/grype/db/provider"
	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/build/transformers"
	"github.com/anchore/grype/grype/db/v6/build/transformers/internal"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/internal/log"
	"github.com/anchore/syft/syft/cpe"
)

var cwePattern = regexp.MustCompile(`^CWE-\d+$`)

type Config struct {
	CPEParts            *strset.Set
	InferNVDFixVersions bool

	// CNA, when set, supplies CVE 5 data that the transformer combines with each NVD record.
	CNA *Index
}

func defaultConfig() Config {
	return Config{
		CPEParts:            strset.New("a", "h", "o"),
		InferNVDFixVersions: true,
	}
}

// withDefaults gives a Config that is zero apart from CNA the full default, CNA kept, as a zero Config always got.
// Any other Config only has a nil CPEParts defaulted, since a false InferNVDFixVersions there is the caller's choice.
func (c Config) withDefaults() Config {
	cna := c.CNA
	c.CNA = nil
	switch {
	case c == (Config{}):
		c = defaultConfig()
	case c.CPEParts == nil:
		c.CPEParts = defaultConfig().CPEParts
	}
	c.CNA = cna
	return c
}

func getVersionFormat(cpe cpe.Attributes, packageSpec *db.PackageSpecifier) string {
	if pkg.HasJvmPackageName(cpe.Product) {
		return "jvm"
	}

	var versionType version.Format

	if packageSpec != nil {
		versionType = version.ParseFormat(packageSpec.Ecosystem)
	} else {
		versionType = version.ParseFormat(cpe.TargetSW)
	}

	if versionType != version.UnknownFormat {
		return strings.ToLower(versionType.String())
	}

	return ""
}

func Transformer(cfg Config) data.NVDTransformerV2 {
	cfg = cfg.withDefaults()
	return func(vulnerability unmarshal.NVDVulnerability, state provider.State) ([]data.Entry, error) {
		return transform(cfg, vulnerability, state)
	}
}

func transform(cfg Config, vulnerability unmarshal.NVDVulnerability, state provider.State) ([]data.Entry, error) {
	var cna *projection
	if cfg.CNA != nil {
		if p, ok := cfg.CNA.take(vulnerability.ID); ok {
			cna = &p
		}
	}

	cpeHandles, packageHandles, cnaHandles, restated, modifications := getAffected(cfg, vulnerability, cna)
	sort.Sort(internal.ByAffectedPackage(packageHandles))
	sort.Sort(internal.ByAffectedPackage(cnaHandles))

	in := []any{
		db.VulnerabilityHandle{
			Name:          vulnerability.ID,
			ProviderID:    state.Provider,
			Provider:      provider.Model(state),
			ModifiedDate:  internal.ParseTime(vulnerability.LastModified),
			PublishedDate: internal.ParseTime(vulnerability.Published),
			Status:        getVulnStatus(vulnerability),
			BlobValue: &db.VulnerabilityBlob{
				ID:            vulnerability.ID,
				Assigners:     getAssigner(vulnerability),
				Description:   strings.TrimSpace(vulnerability.Description()),
				References:    getReferences(vulnerability),
				Severities:    getSeverities(vulnerability),
				Modifications: modifications,
			},
		},
	}

	for _, a := range cpeHandles {
		in = append(in, a)
	}

	for _, a := range packageHandles {
		in = append(in, a)
	}

	in = append(in, wrapCNA(cnaHandles, restated)...)

	for _, cwe := range getCWEs(vulnerability) {
		in = append(in, cwe)
	}

	for _, ssvc := range getSSVC(vulnerability) {
		in = append(in, ssvc)
	}

	return transformers.NewEntries(in...), nil
}

// transformCVE5Only builds the entry for a CVE that has a CVE 5 record and no NVD record. It uses the Config the
// NVD processor was built with, so both pick the same CPE parts and fix inference. The vulnerability is written
// under the `nvd` provider, never `cve5`, with the status of an NVD record that has only been received and
// without severities, and with one modification saying it is built from the CVE record. It returns nothing when the
// record yields no CPE row and no package row, or when the `anchoreadp` container suppresses the CVE.
func transformCVE5Only(cfg Config, p projection, nvdState provider.State) []data.Entry {
	if p.suppression.Enabled {
		return nil
	}
	cfg = cfg.withDefaults()

	id := p.id
	cpeHandles, packageHandles := affectedFromConfigurations(cfg, id, p.cpeSource())
	packageHandles, cnaHandles, restated, _ := splitCNAPackages(packageHandles, cnaPackageHandles(p), p.affectedFrom, p.cpeContainer() == cnaContainer)
	if len(cpeHandles) == 0 && len(packageHandles) == 0 && len(cnaHandles) == 0 {
		return nil
	}
	sort.Sort(internal.ByAffectedPackage(packageHandles))
	sort.Sort(internal.ByAffectedPackage(cnaHandles))

	var assigners []string
	if a := p.assigner; a != "" {
		assigners = []string{a}
	}

	in := []any{
		db.VulnerabilityHandle{
			Name:          id,
			ProviderID:    "nvd",
			Provider:      provider.Model(nvdState),
			ModifiedDate:  internal.ParseTime(p.dateUpdated),
			PublishedDate: internal.ParseTime(p.datePublished),
			Status:        db.UnknownVulnerabilityStatus,
			BlobValue: &db.VulnerabilityBlob{
				ID:          id,
				Assigners:   assigners,
				Description: strings.TrimSpace(cnaDescription(p)),
				References:  cnaReferences(p),
				Modifications: []db.Modification{{
					URL:     cveRecordURL(id),
					Changes: []string{"built from the CVE record: NVD has no record of this CVE"},
				}},
			},
		},
	}

	for _, a := range cpeHandles {
		in = append(in, a)
	}
	for _, a := range packageHandles {
		in = append(in, a)
	}
	in = append(in, wrapCNA(cnaHandles, restated)...)

	return transformers.NewEntries(in...)
}

// wrapCNA wraps the CNA handles for the nvd package merge, putting each package's restated lookup rows on its first.
func wrapCNA(cna []db.AffectedPackageHandle, restated map[string][]db.AffectedPackageHandle) []any {
	var out []any
	for _, h := range cna {
		key := packageLabel(h)
		out = append(out, transformers.CNAAffectedPackage{Handle: h, Restated: restated[key]})
		delete(restated, key)
	}
	return out
}

func cnaDescription(p projection) string {
	for _, d := range p.descriptions {
		if d.Lang == "en" {
			return d.Value
		}
	}
	return ""
}

func cnaReferences(p projection) []db.Reference {
	var references []db.Reference
	for _, ref := range p.references {
		if ref.URL == "" {
			continue
		}
		references = append(references, db.Reference{URL: ref.URL})
	}
	return transformers.DeduplicateReferences(references)
}

func getAssigner(vuln unmarshal.NVDVulnerability) []string {
	if vuln.SourceIdentifier == nil {
		return nil
	}

	assigner := *vuln.SourceIdentifier

	if assigner == "" {
		return nil
	}

	return []string{assigner}
}

func getVulnStatus(vuln unmarshal.NVDVulnerability) db.VulnerabilityStatus {
	if vuln.VulnStatus == nil {
		return db.UnknownVulnerabilityStatus
	}

	// TODO: there is no path for withdrawn?

	// based off of the NVD or CVE list status, set the current vulnerability record status
	// see https://nvd.nist.gov/vuln/vulnerability-status
	s := strings.TrimSpace(strings.ReplaceAll(strings.ToLower(*vuln.VulnStatus), " ", ""))
	switch s {
	case "reserved", "received":
		// reserved (CVE list): A CVE Entry is marked as "RESERVED" when it has been reserved for use by a CVE Numbering Authority (CNA) or security
		//    researcher, but the details of it are not yet populated. A CVE Entry can change from the RESERVED state to being populated at any time
		//    based on a number of factors both internal and external to the CVE List.
		//
		// received (NVD): CVE has been recently published to the CVE List and has been received by the NVD.
		//
		return db.UnknownVulnerabilityStatus
	case "awaitinganalysis", "undergoinganalysis":
		// awaiting analysis (NVD): CVE has been marked for Analysis. Normally once in this state the CVE will be analyzed by NVD staff within 24 hours.
		//
		// undergoing analysis (NVD): CVE has been marked for Analysis. Normally once in this state the CVE will be analyzed by NVD staff within 24 hours.
		//
		return db.VulnerabilityAnalyzing
	case "disputed":
		// disputed (CVE list): When one party disagrees with another party's assertion that a particular issue in software is a vulnerability, a CVE Entry assigned
		//    to that issue may be designated as being "DISPUTED". In these cases, CVE is making no determination as to which party is correct. Instead, we make
		//    note of this dispute and try to offer any public references that will better inform those trying to understand the facts of the issue.
		//    When you see a CVE Entry that is "DISPUTED", we encourage you to research the issue through the references or by contacting the affected
		//    vendor or developer for more information.
		//
		return db.VulnerabilityDisputed
	case "rejected", "reject":
		// reject (CVE list): A CVE Entry listed as "REJECT" is a CVE Entry that is not accepted as a CVE Entry. The reason a CVE Entry is marked
		//    REJECT will most often be stated in the description of the CVE Entry. Possible examples include it being a duplicate CVE Entry, it being
		//    withdrawn by the original requester, it being assigned incorrectly, or some other administrative reason.
		//    As a rule, REJECT CVE Entries should be ignored.
		//
		// rejected (NVD): CVE has been marked as "**REJECT**" in the CVE List. These CVEs are stored in the NVD, but do not show up in search results.
		return db.VulnerabilityRejected
	case "modified", "analyzed", "published":
		// modified (NVD): CVE has been amended by a source (CVE Primary CNA or another CNA). Analysis data supplied by the NVD may be no longer be accurate due to these changes.
		//
		// analyzed (NVD): CVE has had analysis completed and all data associations made. Each Analysis has three sub-types, Initial, Modified and Reanalysis:
		//    Initial: Used to show the first time analysis was performed on a given CVE.
		//    Modified: Used to show that analysis was performed due to a modification the CVE’s information.
		//    Reanalysis: Used to show that new analysis occurred, but was not due to a modification from an external source.Analyzed CVEs do not show a banner on the vulnerability detail page.
		//
		// published (CVE list): The CVE Entry is populated with details. These are a CVE Description and reference link[s] regarding details of the CVE.
		//
		return db.VulnerabilityActive
	}

	return db.UnknownVulnerabilityStatus
}

// getAffected builds CPE and package rows. CPE rows come from the `anchoreadp` cpeApplicability when the CVE 5 record
// has one, even one with only non-vulnerable matches, unless the NVD configurations are present and adpReplaces says
// they stay; else from the NVD configurations when the key is present, else from the CNA's cpeApplicability (see
// cpeSource). CVE 5 package rows are added in every case. What the CVE 5 record changed is returned as modifications
// for the NVD record. A CVE the `anchoreadp` container suppresses gets no rows at all, NVD's included.
func getAffected(cfg Config, vulnerability unmarshal.NVDVulnerability, cna *projection) ([]db.AffectedCPEHandle, []db.AffectedPackageHandle, []db.AffectedPackageHandle, map[string][]db.AffectedPackageHandle, []db.Modification) {
	if cna != nil && cna.suppression.Enabled {
		return nil, nil, nil, nil, cna.modifications(map[string][]string{
			anchoreADPContainer: {fmt.Sprintf("suppressed by %s: %s", anchoreADPContainer, cna.suppression.Reason)},
		})
	}

	configurations := vulnerability.Configurations
	fromCVE5 := cna != nil && (configurations == nil || cna.adpReplaces(configurations))
	if fromCVE5 {
		configurations = cna.cpeSource()
		if vulnerability.Configurations != nil {
			// set before the rows are built, so the CPE lookup package rows built from these matches carry it too
			configurations = withEarlierNVDFixDates(configurations, vulnerability.Configurations)
		}
	}

	cpeHandles, packageHandles := affectedFromConfigurations(cfg, vulnerability.ID, configurations)
	if cna == nil {
		return cpeHandles, packageHandles, nil, nil, nil
	}

	changes := make(map[string][]string)
	c := cna.cpeContainer()
	switch {
	case fromCVE5 && vulnerability.Configurations != nil:
		// only the `anchoreadp` cpeApplicability replaces NVD configurations, and only when the vulnerable matches differ
		changes[c] = append(changes[c], fmt.Sprintf("replaced NVD configurations with %s cpeApplicability", c))
	case fromCVE5 && len(cpeHandles) > 0:
		changes[c] = append(changes[c], fmt.Sprintf("added CPE rows from %s cpeApplicability: the NVD record has no configurations", c))
	}
	lookupHandles, cnaHandles, restated, packageChanges := splitCNAPackages(packageHandles, cnaPackageHandles(*cna), cna.affectedFrom, fromCVE5 && c == cnaContainer)
	changes[cna.affectedFrom] = append(changes[cna.affectedFrom], packageChanges...)
	return cpeHandles, lookupHandles, cnaHandles, restated, cna.modifications(changes)
}

func affectedFromConfigurations(cfg Config, id string, configurations []nvd.Configuration) ([]db.AffectedCPEHandle, []db.AffectedPackageHandle) {
	candidates, err := allCandidates(id, configurations, cfg)
	if err != nil {
		log.WithFields("error", err).Warn("failed to process affected NVD CPEs")
		return nil, nil
	}

	var affectedCPEHandles []db.AffectedCPEHandle
	var affectedPackageHandles []db.AffectedPackageHandle
	for _, candidate := range candidates {
		cpeHandles, packageHandles := affectedApplicationPackage(cfg, id, candidate)
		affectedCPEHandles = append(affectedCPEHandles, cpeHandles...)
		affectedPackageHandles = append(affectedPackageHandles, packageHandles...)
	}

	return affectedCPEHandles, affectedPackageHandles
}

func getCWEs(vulnerability unmarshal.NVDVulnerability) []db.CWEHandle {
	var cwes []db.CWEHandle
	for _, w := range vulnerability.Weaknesses {
		for _, d := range w.Description {
			if !isValidCWE(d.Value) {
				continue
			}
			cwes = append(cwes, db.CWEHandle{
				CVE:    vulnerability.ID,
				CWE:    d.Value,
				Source: w.Source,
				Type:   w.Type,
			})
		}
	}
	return cwes
}

// getSSVC folds NVD's metrics.ssvcV203 array into one SsvcHandle per source entry.
// vulnerability.Metrics is a pointer and, unlike Weaknesses, can be nil.
func getSSVC(vulnerability unmarshal.NVDVulnerability) []db.SsvcHandle {
	if vulnerability.Metrics == nil {
		return nil
	}
	var handles []db.SsvcHandle
	// NVD repeats byte-identical ssvcV203 entries on some records (CVE-2023-43000 carries the
	// same assessment twice, CVE-2025-31277 eight times). An exact repeat carries nothing, so
	// it is dropped; two entries from one source that differ, a re-assessment, are both kept.
	seen := make(map[string]struct{})
	for _, s := range vulnerability.Metrics.SsvcV203 {
		h := db.SsvcHandle{
			Cve:     vulnerability.ID,
			Source:  s.Source,
			Role:    s.SsvcData.Role,
			Version: s.SsvcData.Version,
		}
		h.Timestamp = internal.ParseTime(s.SsvcData.Timestamp)
		for _, opt := range s.SsvcData.Options {
			if opt.Exploitation != nil {
				h.Exploitation = *opt.Exploitation
			}
			if opt.Automatable != nil {
				h.Automatable = *opt.Automatable
			}
			if opt.TechnicalImpact != nil {
				h.TechnicalImpact = *opt.TechnicalImpact
			}
			for _, key := range opt.Unrecognized {
				// the columns cover only the three decision points NVD emits today; a new one
				// would otherwise vanish, which is the silent drop this table exists to end
				log.WithFields("cve", vulnerability.ID, "source", s.Source, "decisionPoint", key).
					Warn("unrecognized NVD SSVC decision point (dropping)")
			}
		}
		k := ssvcDedupKey(h)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		handles = append(handles, h)
	}
	return handles
}

// ssvcDedupKey renders an SsvcHandle's data as a comparable string. SsvcHandle holds a
// *time.Time, so it cannot be a map key directly: two equal times at different addresses
// would not compare equal.
func ssvcDedupKey(h db.SsvcHandle) string {
	var ts string
	if h.Timestamp != nil {
		ts = h.Timestamp.UTC().Format(time.RFC3339Nano)
	}
	return strings.Join([]string{
		h.Cve, h.Source, h.Role, h.Version, ts,
		h.Exploitation, h.Automatable, h.TechnicalImpact,
	}, "\x00")
}

func isValidCWE(cwe string) bool {
	switch cwe {
	case "":
		return false
	case "NVD-CWE-noinfo":
		return false // explicitly skip these rather than fill the database with meaningless entries
	case "NVD-CWE-Other":
		return true
	default:
		return cwePattern.MatchString(cwe)
	}
}

func encodeCPEs(cpes []cpe.Attributes) []string {
	var results []string
	for _, c := range cpes {
		results = append(results, c.String())
	}
	return results
}

func affectedApplicationPackage(cfg Config, vulnID string, p affectedPackageCandidate) ([]db.AffectedCPEHandle, []db.AffectedPackageHandle) {
	var cpeHandles []db.AffectedCPEHandle
	var packageHandles []db.AffectedPackageHandle
	var qualifiers *db.PackageQualifiers

	cpe := getCPEFromAttributes(p.VulnerableCPE)

	if len(p.PlatformCPEs) > 0 {
		qualifiers = &db.PackageQualifiers{
			PlatformCPEs: encodeCPEs(p.PlatformCPEs),
		}
	} else {
		// We currently only attempt to create AffectedPackageHandle entries when there are no Platform CPEs.  We may choose to handle
		// this case in future, but it adds complexity and is not necessary for any of the currently curated mappings
		if packageSpecs, ok := db.CPEPackageSpecifierLookup[cpe.String()]; ok {
			for _, packageSpec := range packageSpecs {
				packageHandles = append(packageHandles, db.AffectedPackageHandle{
					Package: &db.Package{Name: packageSpec.Name, Ecosystem: packageSpec.Ecosystem, CPEs: []db.Cpe{*cpe}},
					BlobValue: &db.PackageBlob{
						CVEs:   []string{vulnID},
						Ranges: getRanges(cfg, p.VulnerableCPE, p.Ranges.toSlice(), vulnID, &packageSpec),
					},
				})
			}
		}
	}

	cpeHandles = append(cpeHandles, db.AffectedCPEHandle{
		CPE: cpe,
		BlobValue: &db.PackageBlob{
			CVEs:       []string{vulnID},
			Qualifiers: qualifiers,
			Ranges:     getRanges(cfg, p.VulnerableCPE, p.Ranges.toSlice(), vulnID, nil),
		},
	})

	return cpeHandles, packageHandles
}

func getRanges(cfg Config, c cpe.Attributes, ras []affectedCPERange, vulnID string, packageSpec *db.PackageSpecifier) []db.Range {
	var ranges []db.Range
	for _, ra := range ras {
		r := getRange(cfg, c, ra, vulnID, packageSpec)
		if r != nil {
			ranges = append(ranges, *r)
		}
	}

	return ranges
}

func getRange(cfg Config, c cpe.Attributes, ra affectedCPERange, vulnID string, packageSpec *db.PackageSpecifier) *db.Range {
	v := db.Version{
		Type:       getVersionFormat(c, packageSpec),
		Constraint: ra.String(),
	}

	if v.Type != "" {
		err := internal.ValidateAffectedVersion(v)
		if err != nil {
			log.Warnf("failed to validate affected version for cve=%s: %v", vulnID, err)
			v.Type = ""
		}
	}

	return &db.Range{
		Version: v,
		Fix:     getFix(cfg, c, ra, vulnID),
	}
}

func getFix(cfg Config, vulnCPE cpe.Attributes, ra affectedCPERange, vulnID string) *db.Fix {
	if !cfg.InferNVDFixVersions {
		return nil
	}

	possiblyFixed := strset.New()
	knownAffected := strset.New()
	unspecifiedSet := strset.New("*", "-", "*")

	if ra.VersionEndExcluding != "" && !unspecifiedSet.Has(ra.VersionEndExcluding) {
		possiblyFixed.Add(ra.VersionEndExcluding)
	}

	if ra.VersionStartIncluding != "" && !unspecifiedSet.Has(ra.VersionStartIncluding) {
		knownAffected.Add(ra.VersionStartIncluding)
	}

	if ra.VersionEndIncluding != "" && !unspecifiedSet.Has(ra.VersionEndIncluding) {
		knownAffected.Add(ra.VersionEndIncluding)
	}

	if !unspecifiedSet.Has(vulnCPE.Version) {
		knownAffected.Add(vulnCPE.Version)
	}

	possiblyFixed.Remove(knownAffected.List()...)

	if possiblyFixed.Size() != 1 {
		return nil
	}

	fixVersion := possiblyFixed.List()[0]

	// only include fix details if we have a date and kind that matches the inferred fix version
	var detail *db.FixDetail
	if ra.FixInfo != (nvd.FixInfo{}) {
		if fixVersion == ra.FixInfo.Version {
			detail = &db.FixDetail{
				Available: &db.FixAvailability{
					Date: internal.ParseTime(ra.FixInfo.Date),
					Kind: ra.FixInfo.Kind,
				},
			}
		} else {
			log.WithFields("cpe", vulnCPE, "vuln", vulnID, "range", ra, "fix", ra.FixInfo.Version).Debug("skipping fix detail because it does not match inferred fix version")
		}
	}
	return &db.Fix{
		Version: fixVersion,
		State:   db.FixedStatus,
		Detail:  detail,
	}
}

func getCPEFromAttributes(atts cpe.Attributes) *db.Cpe {
	return &db.Cpe{
		Part:            atts.Part,
		Vendor:          atts.Vendor,
		Product:         atts.Product,
		Edition:         atts.Edition,
		Language:        atts.Language,
		SoftwareEdition: atts.SWEdition,
		TargetHardware:  atts.TargetHW,
		TargetSoftware:  atts.TargetSW,
		Other:           atts.Other,
	}
}

func getSeverities(vuln unmarshal.NVDVulnerability) []db.Severity {
	sevs := nvd.CvssSummaries(vuln.CVSS()).Sorted()
	var results []db.Severity
	for _, sev := range sevs {
		priority := 2
		if sev.Type == nvd.Primary {
			priority = 1
		}
		results = append(results, db.Severity{
			Scheme: db.SeveritySchemeCVSS,
			Value: db.CVSSSeverity{
				Vector:  sev.Vector,
				Version: sev.Version,
			},
			Source: sev.Source,
			Rank:   priority,
		})
	}

	return results
}

func getReferences(vuln unmarshal.NVDVulnerability) []db.Reference {
	references := []db.Reference{
		{
			URL: "https://nvd.nist.gov/vuln/detail/" + vuln.ID,
		},
	}
	for _, reference := range vuln.References {
		if reference.URL == "" {
			continue
		}
		tags := db.NormalizeReferenceTags(reference.Tags)
		sort.Strings(tags)
		// TODO there is other info we could be capturing too (source)
		references = append(references, db.Reference{
			URL:  reference.URL,
			Tags: tags,
		})
	}

	return transformers.DeduplicateReferences(references)
}
