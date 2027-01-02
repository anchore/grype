package vex

import (
	"fmt"
	"os"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vex/csaf"
	"github.com/anchore/grype/grype/vex/openvex"
)

type documentGroup struct {
	impl      vexProcessorImplementation
	documents []string
}

type Processor struct {
	Options ProcessorOptions
	groups  []documentGroup
}

type vexProcessorImplementation interface {
	// ReadVexDocuments takes a list of vex filenames and returns a single
	// value representing the VEX information in the underlying implementation's
	// format. Returns an error if the files cannot be processed.
	ReadVexDocuments(docs []string) (any, error)

	// FilterMatches matches receives the underlying VEX implementation VEX data and
	// the scanning context and matching results and filters the fixed and
	// not_affected results,moving them to the list of ignored matches.
	FilterMatches(any, []match.IgnoreRule, *pkg.Context, *match.Matches, []match.IgnoredMatch) (*match.Matches, []match.IgnoredMatch, error)

	// AugmentMatches reads known affected VEX products from loaded documents and
	// adds new results to the scanner results when the product is marked as
	// affected in the VEX data.
	AugmentMatches(any, []match.IgnoreRule, *pkg.Context, *match.Matches, []match.IgnoredMatch) (*match.Matches, []match.IgnoredMatch, error)
}

// groupVexDocuments detects the VEX format for each document individually and
// groups documents by their processor implementation so multi-file invocations
// do not depend on the order or format of the first file.
func groupVexDocuments(documents []string) ([]documentGroup, error) {
	// No documents, no implementation
	if len(documents) == 0 {
		return nil, nil
	}

	var csafDocs []string
	var openvexDocs []string

	for _, doc := range documents {
		if _, err := os.Stat(doc); err != nil {
			return nil, fmt.Errorf("VEX document %q not found", doc)
		}

		if csaf.IsCSAF(doc) {
			csafDocs = append(csafDocs, doc)
			continue
		}
		if openvex.IsOpenVex(doc) {
			openvexDocs = append(openvexDocs, doc)
			continue
		}
		if err := csaf.ValidateIfCSAF(doc); err != nil {
			return nil, fmt.Errorf("error loading VEX CSAF document %q: %w", doc, err)
		}

		return nil, fmt.Errorf("unsupported VEX document format for %q", doc)
	}

	var groups []documentGroup
	if len(csafDocs) > 0 {
		groups = append(groups, documentGroup{
			impl:      csaf.New(),
			documents: csafDocs,
		})
	}
	if len(openvexDocs) > 0 {
		groups = append(groups, documentGroup{
			impl:      openvex.New(),
			documents: openvexDocs,
		})
	}

	return groups, nil
}

// NewProcessor returns a new VEX processor
func NewProcessor(opts ProcessorOptions) (*Processor, error) {
	groups, err := groupVexDocuments(opts.Documents)
	if err != nil {
		return nil, fmt.Errorf("unable to create VEX processor: %w", err)
	}

	return &Processor{
		Options: opts,
		groups:  groups,
	}, nil
}

// ProcessorOptions captures the options of the VEX processor.
type ProcessorOptions struct {
	Documents   []string
	IgnoreRules []match.IgnoreRule
}

// ApplyVEX receives the results from a scan run and applies any VEX information
// in the files specified in the grype invocation. Any filtered results will
// be moved to the ignored matches slice.
func (vm *Processor) ApplyVEX(pkgContext *pkg.Context, remainingMatches *match.Matches, ignoredMatches []match.IgnoredMatch) (*match.Matches, []match.IgnoredMatch, error) {
	// If no VEX documents are loaded, just pass through the matches, effectively NOOP
	if len(vm.Options.Documents) == 0 || len(vm.groups) == 0 {
		return remainingMatches, ignoredMatches, nil
	}

	vexRules := extractVexRules(vm.Options.IgnoreRules)

	for _, group := range vm.groups {
		// Read VEX data from all passed documents in this format group
		rawVexData, err := group.impl.ReadVexDocuments(group.documents)
		if err != nil {
			return nil, nil, fmt.Errorf("parsing vex document: %w", err)
		}

		remainingMatches, ignoredMatches, err = group.impl.FilterMatches(
			rawVexData, vexRules, pkgContext, remainingMatches, ignoredMatches,
		)
		if err != nil {
			return nil, nil, fmt.Errorf("checking matches against VEX data: %w", err)
		}

		remainingMatches, ignoredMatches, err = group.impl.AugmentMatches(
			rawVexData, vexRules, pkgContext, remainingMatches, ignoredMatches,
		)
		if err != nil {
			return nil, nil, fmt.Errorf("checking matches to augment from VEX data: %w", err)
		}
	}

	return remainingMatches, ignoredMatches, nil
}

// extractVexRules is a utility function that takes a set of ignore rules and
// extracts those that act on VEX statuses.
func extractVexRules(rules []match.IgnoreRule) []match.IgnoreRule {
	newRules := []match.IgnoreRule{}
	for _, r := range rules {
		if r.VexStatus != "" {
			newRules = append(newRules, r)
			newRules[len(newRules)-1].Namespace = "vex"
		}
	}

	return newRules
}
