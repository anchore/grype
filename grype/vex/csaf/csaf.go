package csaf

import (
	"slices"

	"github.com/gocsaf/csaf/v3/csaf"
)

// advisoryMatch captures the criteria that caused a vulnerability to match a CSAF advisory
type advisoryMatch struct {
	Vulnerability *csaf.Vulnerability
	Status        status
	ProductID     csaf.ProductID
}

// cve returns the CVE of the vulnerability that matched
func (m *advisoryMatch) cve() string {
	if m == nil || m.Vulnerability == nil || m.Vulnerability.CVE == nil {
		return ""
	}

	return string(*m.Vulnerability.CVE)
}

// statement returns the statement of the vulnerability that matched
func (m *advisoryMatch) statement() string {
	if m == nil || m.Vulnerability == nil {
		return ""
	}

	// an impact statement SHALL exist as machine readable flag in /vulnerabilities[]/flags (...)
	for _, flag := range m.Vulnerability.Flags {
		if flag == nil || flag.ProductIds == nil || flag.Label == nil {
			continue
		}
		for _, pID := range *flag.ProductIds {
			if pID == nil {
				continue
			}
			if *pID == m.ProductID {
				return string(*flag.Label)
			}
		}
	}
	// (...) or as human readable justification in /vulnerabilities[]/threats
	for _, th := range m.Vulnerability.Threats {
		if th == nil || th.Category == nil || th.Details == nil {
			continue
		}
		if *th.Category != csaf.CSAFThreatCategoryImpact {
			continue
		}
		for _, pID := range *th.ProductIds {
			if pID == nil {
				continue
			}
			if *pID == m.ProductID {
				return *th.Details
			}
		}
	}

	return ""
}

type advisories []*csaf.Advisory

type indexedAdvisory struct {
	purlToProductIDs map[string][]csaf.ProductID
	vulnsByCVE       map[string][]*csaf.Vulnerability
}

// advisoryIndex pre-indexes CSAF advisories by CVE and ProductTree PURL so VEX
// filtering and augmentation avoid repeatedly walking each advisory's
// ProductTree on every match.
type advisoryIndex struct {
	advs      []indexedAdvisory
	advsByCVE map[string][]int
}

func (idx *advisoryIndex) matches(vulnID, purl string) *advisoryMatch {
	if idx == nil {
		return nil
	}
	for _, advIdx := range idx.advsByCVE[vulnID] {
		adv := &idx.advs[advIdx]
		pids := adv.purlToProductIDs[purl]
		if len(pids) == 0 {
			continue
		}
		if m := findAdvisoryMatch(adv.vulnsByCVE[vulnID], pids); m != nil {
			return m
		}
	}
	return nil
}

func findAdvisoryMatch(vulns []*csaf.Vulnerability, pids []csaf.ProductID) *advisoryMatch {
	for _, vuln := range vulns {
		if vuln.ProductStatus == nil {
			continue
		}
		statusProducts := [8]struct {
			st       status
			products *csaf.Products
		}{
			{firstAffected, vuln.ProductStatus.FirstAffected},
			{firstFixed, vuln.ProductStatus.FirstFixed},
			{fixed, vuln.ProductStatus.Fixed},
			{knownAffected, vuln.ProductStatus.KnownAffected},
			{knownNotAffected, vuln.ProductStatus.KnownNotAffected},
			{lastAffected, vuln.ProductStatus.LastAffected},
			{recommended, vuln.ProductStatus.Recommended},
			{underInvestigation, vuln.ProductStatus.UnderInvestigation},
		}
		for _, entry := range statusProducts {
			if entry.products == nil {
				continue
			}
			for _, p := range *entry.products {
				if p != nil && slices.Contains(pids, *p) {
					return &advisoryMatch{vuln, entry.st, *p}
				}
			}
		}
	}
	return nil
}

// collectPURLToProductIDs walks a CSAF ProductTree once and maps each PURL to
// the ProductIDs that carry it, matching the exact traversal of
// csaf.ProductTree.FindProductIdentificationHelpers (FullProductNames,
// recursive Branches, RelationShips).
func collectPURLToProductIDs(pt *csaf.ProductTree) map[string][]csaf.ProductID {
	if pt == nil {
		return nil
	}
	byPURL := make(map[string][]csaf.ProductID)
	seen := make(map[string]map[csaf.ProductID]struct{})
	addFPN := func(fpn *csaf.FullProductName) {
		if fpn == nil || fpn.ProductID == nil || fpn.ProductIdentificationHelper == nil || fpn.ProductIdentificationHelper.PURL == nil {
			return
		}
		purl := string(*fpn.ProductIdentificationHelper.PURL)
		pid := *fpn.ProductID
		pids := seen[purl]
		if pids == nil {
			pids = make(map[csaf.ProductID]struct{})
			seen[purl] = pids
		}
		if _, exists := pids[pid]; !exists {
			pids[pid] = struct{}{}
			byPURL[purl] = append(byPURL[purl], pid)
		}
	}

	if pt.FullProductNames != nil {
		for _, fpn := range *pt.FullProductNames {
			addFPN(fpn)
		}
	}

	var recBranch func(b *csaf.Branch)
	recBranch = func(b *csaf.Branch) {
		if b == nil {
			return
		}
		addFPN(b.Product)
		for _, c := range b.Branches {
			recBranch(c)
		}
	}
	for _, b := range pt.Branches {
		recBranch(b)
	}

	if pt.RelationShips != nil {
		for _, rel := range *pt.RelationShips {
			if rel != nil {
				addFPN(rel.FullProductName)
			}
		}
	}

	return byPURL
}

func (advisories advisories) buildIndex() *advisoryIndex {
	idx := &advisoryIndex{
		advs:      make([]indexedAdvisory, 0, len(advisories)),
		advsByCVE: make(map[string][]int),
	}

	for _, adv := range advisories {
		if adv == nil || adv.Vulnerabilities == nil || adv.ProductTree == nil {
			continue
		}

		purlToProductIDs := collectPURLToProductIDs(adv.ProductTree)
		if len(purlToProductIDs) == 0 {
			continue
		}

		vulnsByCVE := make(map[string][]*csaf.Vulnerability, len(adv.Vulnerabilities))
		advIdx := len(idx.advs)
		for _, vuln := range adv.Vulnerabilities {
			if vuln == nil || vuln.CVE == nil {
				continue
			}
			cve := string(*vuln.CVE)
			if _, seen := vulnsByCVE[cve]; !seen {
				idx.advsByCVE[cve] = append(idx.advsByCVE[cve], advIdx)
			}
			vulnsByCVE[cve] = append(vulnsByCVE[cve], vuln)
		}
		if len(vulnsByCVE) == 0 {
			continue
		}

		idx.advs = append(idx.advs, indexedAdvisory{
			purlToProductIDs: purlToProductIDs,
			vulnsByCVE:       vulnsByCVE,
		})
	}

	return idx
}

// matches returns the first CSAF advisory to match for a given vulnerability ID and package URL
//
//nolint:gocognit
func (advisories advisories) matches(vulnID, purl string) *advisoryMatch {
	for _, adv := range advisories {
		if adv == nil || adv.Vulnerabilities == nil {
			continue
		}

		// Auxiliary function to find in the advisory the 1st product ID that matches a given pURL
		findProductID := func(products csaf.Products, purl string) csaf.ProductID {
			for _, p := range products {
				if p == nil {
					continue
				}
				if slices.Contains(purlsFromProductIdentificationHelpers(adv.ProductTree.CollectProductIdentificationHelpers(*p)), purl) {
					return *p
				}
			}
			return ""
		}

		for _, vuln := range adv.Vulnerabilities {
			if vuln == nil || vuln.CVE == nil || string(*vuln.CVE) != vulnID {
				continue
			}

			productsByStatus := map[status]*csaf.Products{
				firstAffected:      vuln.ProductStatus.FirstAffected,
				firstFixed:         vuln.ProductStatus.FirstFixed,
				fixed:              vuln.ProductStatus.Fixed,
				knownAffected:      vuln.ProductStatus.KnownAffected,
				knownNotAffected:   vuln.ProductStatus.KnownNotAffected,
				lastAffected:       vuln.ProductStatus.LastAffected,
				recommended:        vuln.ProductStatus.Recommended,
				underInvestigation: vuln.ProductStatus.UnderInvestigation,
			}
			for status, products := range productsByStatus {
				if products == nil {
					continue
				}
				if productID := findProductID(*products, purl); productID != "" {
					return &advisoryMatch{vuln, status, productID}
				}
			}
		}
	}

	return nil
}

// purlsFromProductIdentificationHelpers returns a slice of PackageURLs (string format) given a slice of ProductIdentificationHelpers.
func purlsFromProductIdentificationHelpers(helpers []*csaf.ProductIdentificationHelper) []string {
	var purls []string
	for _, helper := range helpers {
		if helper == nil || helper.PURL == nil {
			continue
		}
		purls = append(purls, string(*helper.PURL))
	}
	return purls
}
