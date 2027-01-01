package csaf

import (
	"testing"

	vexStatus "github.com/anchore/grype/grype/vex/status"
)

func Test_matchesVexStatus(t *testing.T) {
	tests := []struct {
		csafStatus status
		want       vexStatus.Status
	}{
		{firstAffected, vexStatus.Affected},
		{knownAffected, vexStatus.Affected},
		{lastAffected, vexStatus.Affected},
		{firstFixed, vexStatus.Fixed},
		{fixed, vexStatus.Fixed},
		// CSAF 2.0 section 3.2.3.9: recommended versions have a fix and are
		// the vendor-recommended versions for fixing the vulnerability.
		{recommended, vexStatus.Fixed},
		{knownNotAffected, vexStatus.NotAffected},
		{underInvestigation, vexStatus.UnderInvestigation},
	}

	allStatuses := []vexStatus.Status{
		vexStatus.Affected,
		vexStatus.Fixed,
		vexStatus.NotAffected,
		vexStatus.UnderInvestigation,
	}

	for _, test := range tests {
		t.Run(string(test.csafStatus), func(t *testing.T) {
			for _, candidate := range allStatuses {
				want := candidate == test.want
				if got := matchesVexStatus(test.csafStatus, candidate); got != want {
					t.Errorf("matchesVexStatus(%q, %q) = %v, want %v", test.csafStatus, candidate, got, want)
				}
			}
		})
	}

	if matchesVexStatus(status("unknown"), vexStatus.Fixed) {
		t.Error("unknown CSAF status must not match any VEX status")
	}
}
