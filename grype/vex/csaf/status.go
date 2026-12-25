package csaf

import vexStatus "github.com/anchore/grype/grype/vex/status"

type status string

const (
	firstAffected      status = "first_affected"
	firstFixed         status = "first_fixed"
	fixed              status = "fixed"
	knownAffected      status = "known_affected"
	knownNotAffected   status = "known_not_affected"
	lastAffected       status = "last_affected"
	recommended        status = "recommended"
	underInvestigation status = "under_investigation"
)

// matchesVexStatus returns true if the given CSAF status matches the given VEX status.
func matchesVexStatus(csafStatus status, status vexStatus.Status) bool {
	// CSAF implementation has slightly different, richer statuses than the original VEX proposed by CISA
	switch csafStatus {
	case firstAffected, knownAffected, lastAffected:
		return status == vexStatus.Affected
	case firstFixed, fixed, recommended:
		// CSAF 2.0 section 3.2.3.9: recommended versions have a fix and are
		// the vendor-recommended versions for fixing the vulnerability.
		return status == vexStatus.Fixed
	case knownNotAffected:
		return status == vexStatus.NotAffected
	case underInvestigation:
		return status == vexStatus.UnderInvestigation
	default:
		return false
	}
}
