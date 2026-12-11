package nvd

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/db/internal/provider/unmarshal"
	"github.com/anchore/grype/grype/db/internal/provider/unmarshal/nvd"
	"github.com/anchore/grype/grype/db/provider/entry"
	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/build/transformers"
	"github.com/anchore/grype/grype/db/v6/build/transformers/internal"
	"github.com/anchore/grype/grype/version"
)

type bytesOpener struct {
	name     string
	contents []byte
	err      error
}

func (o bytesOpener) Open() (io.ReadCloser, error) {
	if o.err != nil {
		return nil, o.err
	}
	return io.NopCloser(bytes.NewReader(o.contents)), nil
}

func (o bytesOpener) String() string { return o.name }

// cve5Envelope wraps item the way vunnel writes it to a results store.
func cve5Envelope(t *testing.T, id string, item []byte) entry.Opener {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"schema":     "https://example.invalid/schema/vulnerability/cve5/schema-5.2.0.json",
		"identifier": id,
		"item":       json.RawMessage(item),
	})
	require.NoError(t, err)
	return bytesOpener{name: id, contents: b}
}

func openers(ops ...entry.Opener) <-chan entry.Opener {
	ch := make(chan entry.Opener, len(ops))
	for _, o := range ops {
		ch <- o
	}
	close(ch)
	return ch
}

func readCVE5Fixture(t *testing.T, cve string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "cna", "cve5", cve+".json"))
	require.NoError(t, err)
	return b
}

func cve5Opener(t *testing.T, cve string) entry.Opener {
	t.Helper()
	return cve5Envelope(t, "2026/"+strings.ToLower(cve), readCVE5Fixture(t, cve))
}

// loadCVE5Fixture decodes an unmodified cvelistV5 record.
func loadCVE5Fixture(t *testing.T, cve string) unmarshal.CVE5Record {
	t.Helper()
	records, err := unmarshal.CVE5Entries(bytes.NewReader(readCVE5Fixture(t, cve)))
	require.NoError(t, err)
	require.Len(t, records, 1)
	return records[0]
}

// cnaOnly projects a record with the CNA's affected list even when it has an `anchoreadp` container, for the
// table cases that exercise the rules on the CNA's entries. The build selects the `anchoreadp` list instead.
func cnaOnly(r unmarshal.CVE5Record) projection {
	p := project(r)
	p.affected = r.Containers.CNA.Affected
	p.affectedDates = r.Containers.CNA.ObservedFixDates
	return p
}

func newTestIndex(t *testing.T, cves ...string) *Index {
	t.Helper()
	var ops []entry.Opener
	for _, c := range cves {
		ops = append(ops, cve5Opener(t, c))
	}
	idx, err := NewIndex(openers(ops...))
	require.NoError(t, err)
	return idx
}

func TestNewIndex_keepAndSkipRules(t *testing.T) {
	tests := []struct {
		cve  string
		kept bool
		why  string
	}{
		{cve: "CVE-2026-85091", kept: true, why: "cpeApplicability and a purl"},
		{cve: "CVE-2026-59650", kept: true, why: "purls without cpeApplicability"},
		{cve: "CVE-2026-41608", kept: true, why: "collectionURL without a purl"},
		{cve: "CVE-2026-31391", kept: true, why: "cpeApplicability only"},
		{cve: "CVE-2026-13500", kept: false, why: "vendor and product only"},
		{cve: "CVE-2026-92789", kept: true, why: "anchoreadp cpeApplicability and purl, with nothing usable in the CNA container"},
	}

	var cves []string
	for _, tt := range tests {
		cves = append(cves, tt.cve)
	}
	idx := newTestIndex(t, cves...)

	require.Equal(t, len(tests), idx.count, "count includes records that are not kept")
	for _, tt := range tests {
		t.Run(tt.cve, func(t *testing.T) {
			r, ok := idx.take(tt.cve)
			require.Equal(t, tt.kept, ok, tt.why)
			if ok {
				require.Equal(t, tt.cve, r.id)
			}
		})
	}
}

func TestIndex_TakeIsCaseInsensitiveAndConsumes(t *testing.T) {
	idx := newTestIndex(t, "CVE-2026-85091", "CVE-2026-59650")

	r, ok := idx.take("cve-2026-85091")
	require.True(t, ok)
	require.Equal(t, "CVE-2026-85091", r.id)

	_, ok = idx.take("CVE-2026-00000")
	require.False(t, ok)

	left := idx.leftovers()
	require.Len(t, left, 1)
	require.Equal(t, "CVE-2026-59650", left[0].id)

	// a record is removed when taken, so taking it again returns nothing
	_, ok = idx.take("CVE-2026-85091")
	require.False(t, ok)
	require.Len(t, idx.leftovers(), 1)
}

func TestIndex_LeftoversSortedAndPublishedOnly(t *testing.T) {
	// real REJECTED records carry no CNA data, so one real record has its state edited to REJECTED here
	rejected := bytes.Replace(readCVE5Fixture(t, "CVE-2026-53835"), []byte(`"state": "PUBLISHED"`), []byte(`"state": "REJECTED"`), 1)
	require.Contains(t, string(rejected), "REJECTED")

	idx, err := NewIndex(openers(
		cve5Opener(t, "CVE-2026-85091"),
		cve5Envelope(t, "2026/cve-2026-53835", rejected),
		cve5Opener(t, "CVE-2026-41608"),
		cve5Opener(t, "CVE-2026-59650"),
	))
	require.NoError(t, err)
	require.Equal(t, 4, idx.count)

	var ids []string
	for _, r := range idx.leftovers() {
		ids = append(ids, r.id)
	}
	require.Equal(t, []string{"CVE-2026-41608", "CVE-2026-59650", "CVE-2026-85091"}, ids)
}

func TestNewIndex_badRecordsAreSkippedAndCounted(t *testing.T) {
	idx, err := NewIndex(openers(
		cve5Opener(t, "CVE-2026-85091"),
		bytesOpener{name: "2026/not-an-envelope", contents: []byte(`not json`)},
		cve5Envelope(t, "2026/cve-2026-00001", []byte(`"a string, not a record"`)),
	))
	require.NoError(t, err)
	require.Equal(t, 3, idx.count)
	require.Equal(t, 1, idx.decoded)
	require.Len(t, idx.leftovers(), 1)
}

func TestNewIndex_unsupportedSchemaIsSkipped(t *testing.T) {
	envelope := func(schema string) entry.Opener {
		b, err := json.Marshal(map[string]any{"schema": schema, "identifier": "2026/cve-2026-85091", "item": json.RawMessage(readCVE5Fixture(t, "CVE-2026-85091"))})
		require.NoError(t, err)
		return bytesOpener{name: schema, contents: b}
	}

	idx, err := NewIndex(openers(
		envelope("https://example.invalid/schema/vulnerability/cve5/schema-6.0.0.json"),
		envelope("https://example.invalid/schema/vulnerability/nvd/schema-5.2.0.json"),
	))
	require.ErrorContains(t, err, "none of the 2 records decode under a supported schema")
	require.Nil(t, idx)
}

func TestNewIndex_openFailureIsAnError(t *testing.T) {
	idx, err := NewIndex(openers(bytesOpener{name: "broken", err: io.ErrUnexpectedEOF}))
	require.Error(t, err)
	require.Nil(t, idx)
}

func TestNewIndex_laterDuplicateReplacesEarlier(t *testing.T) {
	idx, err := NewIndex(openers(
		cve5Opener(t, "CVE-2026-85091"),
		cve5Opener(t, "CVE-2026-85091"),
	))
	require.NoError(t, err)
	require.Equal(t, 2, idx.count)
	require.Len(t, idx.leftovers(), 1)
}

func TestProjection_hasData(t *testing.T) {
	purl := []unmarshal.CVE5Affected{{PackageURL: "pkg:pypi/thrift"}}
	productOnly := []unmarshal.CVE5Affected{{Vendor: "Apache", Product: "Thrift"}}
	cpe := []nvd.Configuration{{}}

	require.False(t, projection{affected: productOnly}.hasData())
	require.True(t, projection{affected: purl}.hasData())
	require.True(t, projection{affected: []unmarshal.CVE5Affected{{CollectionURL: "https://pypi.org/"}}}.hasData())
	require.True(t, projection{cnaCPE: cpe}.hasData())
	require.True(t, projection{adpCPE: cpe, affected: productOnly}.hasData(), "anchoreadp cpeApplicability alone is enough")
}

// the records are unmodified from the published dataset
func TestIndex_selectsAffectedList(t *testing.T) {
	tests := []struct {
		name string
		cve  string
		want []wantPackage
	}{
		{
			name: "anchoreadp list replaces a CNA list with the same package",
			cve:  "CVE-2026-41608",
			want: []wantPackage{{"python", "thrift", []wantRange{{"pypi", "< 0.24.0", "0.24.0"}}}},
		},
		{
			name: "anchoreadp list names purls where the CNA names products",
			cve:  "CVE-2026-47392",
			want: []wantPackage{
				{"python", "praisonai", []wantRange{{"pypi", "< 4.6.40", "4.6.40"}}},
				{"python", "praisonaiagents", []wantRange{{"pypi", "< 1.6.40", "1.6.40"}}},
			},
		},
		{
			name: "anchoreadp ranges replace free text versions",
			cve:  "CVE-2025-7783",
			want: []wantPackage{{"npm", "form-data", []wantRange{
				{"npm", "< 2.5.4", "2.5.4"},
				{"npm", ">= 3.0.0, < 3.0.4", "3.0.4"},
				{"npm", ">= 4.0.0, < 4.0.4", "4.0.4"},
			}}},
		},
		{
			name: "the lists are not merged, so the CNA's seata-server gets no row",
			cve:  "CVE-2025-32897",
			want: []wantPackage{{"java-archive", "org.apache.seata:seata-config-core", []wantRange{{"maven", ">= 2.0.0, < 2.3.0", "2.3.0"}}}},
		},
		{
			name: "crate entries come from the anchoreadp list",
			cve:  "CVE-2026-40034",
			want: []wantPackage{
				{"rust-crate", "gitoxide", []wantRange{{"cargo", "< 0.5.21", "0.5.21"}}},
				{"rust-crate", "gix-submodule", []wantRange{{"cargo", "< 0.29.0", "0.29.0"}}},
				{"rust-crate", "gix", []wantRange{{"cargo", "< 0.84.0", "0.84.0"}}},
			},
		},
		{
			name: "a record with no anchoreadp container keeps the CNA's list",
			cve:  "CVE-2026-53424",
			want: []wantPackage{{"hex", "samly", []wantRange{{"hex", ">= 0.3.0", ""}}}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.cve+" "+tt.name, func(t *testing.T) {
			p, ok := newTestIndex(t, tt.cve).take(tt.cve)
			require.True(t, ok)
			require.Equal(t, tt.want, summarizeCNAPackages(cnaPackageHandles(p)))
		})
	}
}

// the CNA entry of this record has a collectionURL and no purl, so a purl on the selected entry shows the row came
// from the anchoreadp list
func TestIndex_selectedListIsAnchoreADPForCVE202666053(t *testing.T) {
	p, ok := newTestIndex(t, "CVE-2026-66053").take("CVE-2026-66053")
	require.True(t, ok)

	require.Len(t, p.affected, 1)
	require.Equal(t, "pkg:pypi/thrift", p.affected[0].PackageURL)
	require.Equal(t, []wantPackage{
		{"python", "thrift", []wantRange{{"pypi", "< 0.24.0", "0.24.0"}}},
	}, summarizeCNAPackages(cnaPackageHandles(p)))
}

func TestProjection_CPESource(t *testing.T) {
	published := func(t *testing.T, cve string) projection {
		t.Helper()
		p, ok := newTestIndex(t, cve).take(cve)
		require.True(t, ok)
		return p
	}
	criteria := func(cfgs []nvd.Configuration) (out []string) {
		for _, c := range cfgs {
			for _, n := range c.Nodes {
				for _, m := range n.CpeMatch {
					out = append(out, m.Criteria)
				}
			}
		}
		return out
	}

	t.Run("anchoreadp when the CNA has none", func(t *testing.T) {
		p := published(t, "CVE-2026-92789")
		require.Empty(t, p.cnaCPE)
		require.Equal(t, []string{
			"cpe:2.3:a:graylog:graylog:*:*:*:*:*:maven:*:*",
			"cpe:2.3:a:org.graylog2:graylog2-server:*:*:*:*:*:maven:*:*",
		}, criteria(p.cpeSource()))
	})

	t.Run("anchoreadp over a different CNA list", func(t *testing.T) {
		p := published(t, "CVE-2026-0229")
		require.NotEmpty(t, p.cnaCPE)
		require.NotEmpty(t, p.adpCPE)
		require.NotEqual(t, p.cnaCPE, p.adpCPE)
		require.Equal(t, p.adpCPE, p.cpeSource())
	})

	t.Run("the CNA's when there is no anchoreadp one", func(t *testing.T) {
		p := published(t, "CVE-2026-85091")
		require.Empty(t, p.adpCPE)
		require.Equal(t, p.cnaCPE, p.cpeSource())
		require.NotEmpty(t, p.cpeSource())
	})

	// the CNA matches below are from unmodified published records
	for _, tt := range []struct {
		name string
		cve  string
		want []string
	}{
		{"no version range and a hyphen version", "CVE-2026-34967", nil},
		{"no version range and a wildcard version", "CVE-2026-59704", nil},
		{"versionEndExcluding is a commit hash", "CVE-2026-44405", nil},
		{"versionEndIncluding is a commit hash", "CVE-2026-97731", nil},
		{"versionEndExcluding is a date", "CVE-2025-48964", []string{"cpe:2.3:a:iputils:iputils:*:*:*:*:*:*:*:*"}},
	} {
		t.Run("CNA match kept or dropped: "+tt.name, func(t *testing.T) {
			p := published(t, tt.cve)
			require.Empty(t, p.adpCPE)
			require.NotEmpty(t, p.cnaCPE)
			require.Equal(t, tt.want, criteria(p.cpeSource()))
		})
	}

	// each case makes one declared edit to a bound of an unmodified published record
	for _, tt := range []struct {
		name     string
		cve      string
		old, new string
	}{
		{"versionEndIncluding is an uppercase commit hash", "CVE-2026-97731", `"versionEndIncluding": "7aac2a2c5b7c882e68c1ce017d8256be2feea27f"`, `"versionEndIncluding": "7AAC2A2C5B7C882E68C1CE017D8256BE2FEEA27F"`},
		{"versionEndExcluding is free text", "CVE-2025-48964", `"versionEndExcluding": "20250602"`, `"versionEndExcluding": "N/A"`},
	} {
		t.Run("CNA match dropped after an edit: "+tt.name, func(t *testing.T) {
			edited := bytes.Replace(readCVE5Fixture(t, tt.cve), []byte(tt.old), []byte(tt.new), 1)
			require.Contains(t, string(edited), tt.new)

			idx, err := NewIndex(openers(cve5Envelope(t, "2026/"+strings.ToLower(tt.cve), edited)))
			require.NoError(t, err)
			p, ok := idx.take(tt.cve)
			require.True(t, ok)
			require.Empty(t, p.adpCPE)
			require.NotEmpty(t, p.cnaCPE)
			require.Nil(t, criteria(p.cpeSource()))
		})
	}

	t.Run("an excluded assigner's CNA list is dropped but anchoreadp's is used", func(t *testing.T) {
		cna, adp := []nvd.Configuration{{}}, []nvd.Configuration{{Nodes: []nvd.Node{{}}}}
		require.Nil(t, projection{assigner: "Linux", cnaCPE: cna}.cpeSource())
		require.Equal(t, adp, projection{assigner: "Linux", cnaCPE: cna, adpCPE: adp}.cpeSource())
	})
}

func TestCPEApplicabilityUsable(t *testing.T) {
	require.False(t, cpeApplicabilityUsable("Linux"))
	require.True(t, cpeApplicabilityUsable("VulnCheck"))
	require.True(t, cpeApplicabilityUsable(""))
}

type wantRange struct {
	versionType string
	constraint  string
	fix         string
}

type wantPackage struct {
	ecosystem string
	name      string
	ranges    []wantRange
}

func summarizeCNAPackages(handles []db.AffectedPackageHandle) []wantPackage {
	var out []wantPackage
	for _, h := range handles {
		p := wantPackage{ecosystem: h.Package.Ecosystem, name: h.Package.Name}
		for _, r := range h.BlobValue.Ranges {
			wr := wantRange{versionType: r.Version.Type, constraint: r.Version.Constraint}
			if r.Fix != nil {
				wr.fix = r.Fix.Version
			}
			p.ranges = append(p.ranges, wr)
		}
		out = append(out, p)
	}
	return out
}

// the cases are unmodified cvelistV5 records, so a change in how an entry is read shows up as a failure here
func TestCNAPackageHandles_fixtures(t *testing.T) {
	tests := []struct {
		name string
		cve  string
		want []wantPackage
	}{
		// supported-ecosystems
		{
			name: "purl type in the table is compared fuzzily",
			cve:  "CVE-2026-40034",
			want: []wantPackage{
				{"rust-crate", "gitoxide", []wantRange{{"cargo", "< 0.5.21", "0.5.21"}}},
				{"rust-crate", "gix", []wantRange{{"cargo", "< 0.29.0", "0.29.0"}}},
				{"rust-crate", "gix", []wantRange{{"cargo", "< 0.84.0", "0.84.0"}}},
			},
		},
		{
			name: "registry host with a path",
			cve:  "CVE-2025-63041",
			want: []wantPackage{
				{"wordpress-plugin", "forget-about-shortcode-buttons", []wantRange{{"wordpress-plugin", "<= 2.1.3", ""}}},
			},
		},
		{
			name: "hex purl beside pkg:github entries",
			cve:  "CVE-2026-53424",
			want: []wantPackage{
				{"hex", "samly", []wantRange{{"hex", ">= 0.3.0", ""}}},
			},
		},
		{
			name: "wordpress theme",
			cve:  "CVE-2025-22792",
		},
		{
			name: "pkg:github purl only",
			cve:  "CVE-2026-85091",
		},
		{
			name: "vendor and product only",
			cve:  "CVE-2026-13500",
		},
		{
			name: "linux kernel entries have no locator",
			cve:  "CVE-2026-31391",
		},
		{
			name: "collectionURL with a trailing slash",
			cve:  "CVE-2026-41608",
			want: []wantPackage{
				{"python", "thrift", []wantRange{{"pypi", "< 0.24.0", "0.24.0"}}},
			},
		},
		{
			name: "collectionURL without a trailing slash",
			cve:  "CVE-2026-66053",
			want: []wantPackage{
				{"python", "thrift", []wantRange{{"pypi", "< 0.24.0", "0.24.0"}}},
			},
		},
		{
			name: "maven purls, where the purl wins over packageName",
			cve:  "CVE-2026-59650",
			want: []wantPackage{
				{"java-archive", "org.bouncycastle:bcprov-jdk18on", []wantRange{{"maven", "< 1.85", "1.85"}}},
				{"java-archive", "org.bouncycastle:bcprov-lts8on", []wantRange{{"maven", ">= 2.73.0, < 2.73.12", "2.73.12"}}},
			},
		},
		{
			name: "composer purl keeps the vendor, as the github transformer names the package",
			cve:  "CVE-2026-72778",
			want: []wantPackage{
				{"php-composer", "craftcms/cms", []wantRange{{"composer", ">= 5.0.0-RC1, < 5.10.6", "5.10.6"}}},
				{"php-composer", "craftcms/cms", []wantRange{{"composer", ">= 4.0.0-RC1, < 4.18.2", "4.18.2"}}},
			},
		},
		{
			name: "several ranges for one package",
			cve:  "CVE-2026-8763",
			want: []wantPackage{
				{"java-archive", "org.bouncycastle:bcprov-jdk18on", []wantRange{{"maven", "< 1.85", "1.85"}}},
				{"java-archive", "org.bouncycastle:bcprov-lts8on", []wantRange{{"maven", ">= 2.73.0, < 2.73.12", "2.73.12"}}},
				{"java-archive", "org.bouncycastle:bc-fips", []wantRange{
					{"maven", ">= 1.0.0, < 1.0.2.7", "1.0.2.7"},
					{"maven", ">= 2.0.0, < 2.0.2", "2.0.2"},
					{"maven", ">= 2.1.0, < 2.1.3", "2.1.3"},
				}},
			},
		},

		// ranges-no-broader-than-stated
		{
			name: "lower bound and exclusive upper bound, from a group:artifact packageName",
			cve:  "CVE-2025-32897",
			want: []wantPackage{
				{"java-archive", "org.apache.seata:seata-server", []wantRange{{"maven", ">= 2.0.0, < 2.3.0", "2.3.0"}}},
			},
		},
		{
			name: "change above the upper bound is ignored",
			cve:  "CVE-2025-43839",
			want: []wantPackage{
				{"wordpress-plugin", "bp-messages-tool", []wantRange{{"wordpress-plugin", "<= 2.2", ""}}},
			},
		},
		{
			name: "change inside a range drops that item only",
			cve:  "CVE-2026-2415",
			want: []wantPackage{
				{"python", "pretix", []wantRange{
					{"pypi", ">= 4.16.0, < 2025.9.0", "2025.9.0"},
					{"pypi", ">= 2026.1.0, < 2026.1.1", "2026.1.1"},
				}},
			},
		},
		{
			name: "unaffected item adds nothing",
			cve:  "CVE-2026-53835",
			want: []wantPackage{
				{"npm", "openclaw", []wantRange{{"npm", "< 2026.5.6", "2026.5.6"}}},
			},
		},
		{
			name: "exact version",
			cve:  "CVE-2025-22624",
			want: []wantPackage{
				{"wordpress-plugin", "foogallery", []wantRange{{"wordpress-plugin", "= 2.4.29", ""}}},
			},
		},
		{
			name: "placeholder with no bound",
			cve:  "CVE-2026-25904",
		},
		{
			name: "range written as free text",
			cve:  "CVE-2025-7783",
		},
		{
			name: "default status affected",
			cve:  "CVE-2025-47909",
		},
	}

	for _, tt := range tests {
		t.Run(tt.cve+" "+tt.name, func(t *testing.T) {
			got := summarizeCNAPackages(cnaPackageHandles(cnaOnly(loadCVE5Fixture(t, tt.cve))))
			require.Equal(t, tt.want, got)
		})
	}
}

func TestCNAPackageHandles_noUpperBoundIsNotAFix(t *testing.T) {
	// CVE-2026-53424's hex entry is {version "0.3.0", lessThan "*"}
	handles := cnaPackageHandles(cnaOnly(loadCVE5Fixture(t, "CVE-2026-53424")))
	require.Len(t, handles, 1)
	require.Len(t, handles[0].BlobValue.Ranges, 1)
	require.Nil(t, handles[0].BlobValue.Ranges[0].Fix)
	require.Equal(t, []string{"CVE-2026-53424"}, handles[0].BlobValue.CVEs)
}

func TestCNAPackageHandles_unknownFormatTypesCompareFuzzily(t *testing.T) {
	for _, tc := range []struct{ cve, versionType string }{
		{"CVE-2026-40034", "cargo"},
		{"CVE-2025-63041", "wordpress-plugin"},
	} {
		handles := cnaPackageHandles(cnaOnly(loadCVE5Fixture(t, tc.cve)))
		require.NotEmpty(t, handles)
		for _, h := range handles {
			for _, r := range h.BlobValue.Ranges {
				require.Equal(t, tc.versionType, r.Version.Type)
				require.Equal(t, version.UnknownFormat, version.ParseFormat(r.Version.Type))
			}
		}
	}
}

func TestCNAPackageHandles_locator(t *testing.T) {
	affected := func(purl, collectionURL, packageName string) projection {
		var r projection
		r.id = "CVE-2026-00001"
		r.affected = []unmarshal.CVE5Affected{{
			PackageURL:    purl,
			CollectionURL: collectionURL,
			PackageName:   packageName,
			Versions:      []unmarshal.CVE5Version{{Version: "0", LessThan: "2.0.0", Status: "affected"}},
		}}
		return r
	}

	tests := []struct {
		name string
		rec  projection
		want []wantPackage
	}{
		{
			name: "purl wins over collectionURL and packageName",
			rec:  affected("pkg:pypi/real-name", "https://registry.npmjs.org/", "other"),
			want: []wantPackage{{"python", "real-name", []wantRange{{"pypi", "< 2.0.0", "2.0.0"}}}},
		},
		{
			name: "scheme, host case and path are ignored",
			rec:  affected("", "HTTP://Registry.NPMJS.org/some/path", "left-pad"),
			want: []wantPackage{{"npm", "left-pad", []wantRange{{"npm", "< 2.0.0", "2.0.0"}}}},
		},
		{
			name: "collectionURL without a scheme",
			rec:  affected("", "crates.io", "serde"),
			want: []wantPackage{{"rust-crate", "serde", []wantRange{{"cargo", "< 2.0.0", "2.0.0"}}}},
		},
		{
			name: "scoped npm package from a registry host",
			rec:  affected("", "https://www.npmjs.com/", "@scope/name"),
			want: []wantPackage{{"npm", "@scope/name", []wantRange{{"npm", "< 2.0.0", "2.0.0"}}}},
		},
		{
			name: "go module path from a registry host",
			rec:  affected("", "https://pkg.go.dev", "github.com/example/mod"),
			want: []wantPackage{{"go-module", "github.com/example/mod", []wantRange{{"golang", "< 2.0.0", "2.0.0"}}}},
		},
		{
			name: "go module purl keeps its namespace",
			rec:  affected("pkg:golang/github.com/example/mod", "", ""),
			want: []wantPackage{{"go-module", "github.com/example/mod", []wantRange{{"golang", "< 2.0.0", "2.0.0"}}}},
		},
		{
			name: "pypi names are normalized",
			rec:  affected("pkg:pypi/Some_Package", "", ""),
			want: []wantPackage{{"python", "some-package", []wantRange{{"pypi", "< 2.0.0", "2.0.0"}}}},
		},
		{
			name: "swift purl with no version is named by its repository path",
			rec:  affected("pkg:swift/github.com/apple/swift-nio", "", ""),
			want: []wantPackage{{"swift", "github.com/apple/swift-nio", []wantRange{{"swift", "< 2.0.0", "2.0.0"}}}},
		},
		{
			name: "pub purl",
			rec:  affected("pkg:pub/http", "", ""),
			want: []wantPackage{{"dart-pub", "http", []wantRange{{"pub", "< 2.0.0", "2.0.0"}}}},
		},
		{
			name: "purl type not in the table",
			rec:  affected("pkg:cpan/Some-Module", "", ""),
		},
		{
			name: "pkg:github purl on github.com",
			rec:  affected("pkg:github/example/repo", "https://github.com", "example/repo"),
		},
		{
			name: "host not in the table",
			rec:  affected("", "https://example.com/pypi", "thrift"),
		},
		{
			name: "wordpress themes are not plugins",
			rec:  affected("", "https://wordpress.org/themes", "some-theme"),
		},
		{
			name: "wordpress.org with no path",
			rec:  affected("", "https://wordpress.org", "something"),
		},
		{
			name: "maven packageName without a group",
			rec:  affected("", "https://repo1.maven.org/maven2", "artifact-only"),
		},
		{
			name: "maven purl without a group",
			rec:  affected("pkg:maven/artifact-only", "", ""),
		},
		{
			name: "registry host without a packageName",
			rec:  affected("", "https://pypi.org/", ""),
		},
		{
			name: "unparseable purl falls back to the collectionURL",
			rec:  affected("not a purl", "https://pypi.org/", "thrift"),
			want: []wantPackage{{"python", "thrift", []wantRange{{"pypi", "< 2.0.0", "2.0.0"}}}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, summarizeCNAPackages(cnaPackageHandles(tt.rec)))
		})
	}
}

func TestCNARanges_rules(t *testing.T) {
	item := func(v, lt, lte string, changes ...unmarshal.CVE5Change) unmarshal.CVE5Version {
		return unmarshal.CVE5Version{Version: v, LessThan: lt, LessThanOrEqual: lte, Status: "affected", Changes: changes}
	}

	tests := []struct {
		name  string
		purl  string
		items []unmarshal.CVE5Version
		want  []wantRange
	}{
		{
			name:  "lower bound with inclusive upper bound",
			purl:  "npm",
			items: []unmarshal.CVE5Version{item("1.0.0", "", "1.5.0")},
			want:  []wantRange{{"npm", ">= 1.0.0, <= 1.5.0", ""}},
		},
		{
			name:  "placeholder lower bound with exclusive upper bound",
			purl:  "pypi",
			items: []unmarshal.CVE5Version{item("n/a", "3.0", "")},
			want:  []wantRange{{"pypi", "< 3.0", "3.0"}},
		},
		{
			name:  "star upper bound after a placeholder lower bound",
			purl:  "pypi",
			items: []unmarshal.CVE5Version{item("0", "*", "")},
		},
		{
			name:  "star inclusive upper bound",
			purl:  "pypi",
			items: []unmarshal.CVE5Version{item("1.0", "", "*")},
			want:  []wantRange{{"pypi", ">= 1.0", ""}},
		},
		{
			name:  "any change when there is no upper bound",
			purl:  "pypi",
			items: []unmarshal.CVE5Version{item("1.0", "*", "", unmarshal.CVE5Change{At: "9.9", Status: "unaffected"})},
		},
		{
			name:  "change at the upper bound is ignored",
			purl:  "pypi",
			items: []unmarshal.CVE5Version{item("1.0", "2.0", "", unmarshal.CVE5Change{At: "2.0", Status: "unaffected"})},
			want:  []wantRange{{"pypi", ">= 1.0, < 2.0", "2.0"}},
		},
		{
			name:  "change below the upper bound",
			purl:  "pypi",
			items: []unmarshal.CVE5Version{item("1.0", "2.0", "", unmarshal.CVE5Change{At: "1.5", Status: "unaffected"})},
		},
		{
			name:  "change that cannot be compared",
			purl:  "pypi",
			items: []unmarshal.CVE5Version{item("1.0", "2.0", "", unmarshal.CVE5Change{At: "not a version", Status: "unaffected"})},
		},
		{
			name:  "lessThan and lessThanOrEqual together",
			purl:  "pypi",
			items: []unmarshal.CVE5Version{item("1.0", "2.0", "2.1")},
		},
		{
			name: "unspecified and unknown versions",
			purl: "pypi",
			items: []unmarshal.CVE5Version{
				item("unspecified", "2.0", ""),
				item("unknown", "", ""),
				item("1.0", "unspecified", ""),
			},
		},
		{
			name: "free text and star inside a version",
			purl: "pypi",
			items: []unmarshal.CVE5Version{
				item(">= 1.0", "", ""),
				item("1.*", "", ""),
				item("1.0", "2.*", ""),
				item("1.0,2.0", "", ""),
				item("1.0=", "", ""),
			},
		},
		{
			name: "status other than affected",
			purl: "pypi",
			items: []unmarshal.CVE5Version{
				{Version: "1.0", LessThan: "2.0", Status: "unaffected"},
				{Version: "1.0", LessThan: "2.0", Status: "unknown"},
			},
		},
		{
			name:  "a constraint that fails validation drops only its item",
			purl:  "pypi",
			items: []unmarshal.CVE5Version{item("1.0", "2.0", ""), item("1.0", "", "foo")},
			want:  []wantRange{{"pypi", ">= 1.0, < 2.0", "2.0"}},
		},
		{
			name: "commit hash upper bound for maven",
			purl: "maven",
			items: []unmarshal.CVE5Version{
				item("0", "8d48642b", ""),
				item("1a2b3c4d", "8d48642b", ""),
			},
		},
		{
			name: "commit hash upper bound for npm",
			purl: "npm",
			items: []unmarshal.CVE5Version{
				item("0", "8d48642b", ""),
				item("1a2b3c4d", "8d48642b", ""),
			},
		},
		{
			name:  "uppercase commit hash upper bound",
			purl:  "maven",
			items: []unmarshal.CVE5Version{item("0", "8D48642B", "")},
		},
		{
			name:  "sha-256 commit hash upper bound",
			purl:  "npm",
			items: []unmarshal.CVE5Version{item("0", "8d48642b"+strings.Repeat("0123abcd", 7), "")},
		},
		{
			name:  "lower bound equal to zero with no upper bound",
			purl:  "npm",
			items: []unmarshal.CVE5Version{item("0.0.0", "*", "")},
		},
		{
			name:  "version holding a pipe",
			purl:  "npm",
			items: []unmarshal.CVE5Version{item("1.0||2.0", "", "")},
		},
		{
			name:  "change at an inclusive upper bound",
			purl:  "npm",
			items: []unmarshal.CVE5Version{item("1.0.0", "", "1.2.0", unmarshal.CVE5Change{At: "1.2.0", Status: "unaffected"})},
		},
		{
			name:  "versionType does not affect the mapping",
			purl:  "pypi",
			items: []unmarshal.CVE5Version{{Version: "1.0", LessThan: "2.0", Status: "affected", VersionType: "git"}},
			want:  []wantRange{{"pypi", ">= 1.0, < 2.0", "2.0"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []wantRange
			for _, r := range cnaRanges("CVE-2026-00001", tt.purl, tt.items, nil) {
				wr := wantRange{versionType: r.Version.Type, constraint: r.Version.Constraint}
				if r.Fix != nil {
					wr.fix = r.Fix.Version
				}
				got = append(got, wr)
			}
			require.Equal(t, tt.want, got)
		})
	}
}

// cnaPurlTypes are the purl types of the cna-reconciliation spec's supported-ecosystems requirement.
var cnaPurlTypes = []string{"maven", "pypi", "npm", "golang", "cargo", "gem", "composer", "nuget", "hex", "pub", "swift", "wordpress-plugin"}

func cnaRangeSummary(purlType string, item unmarshal.CVE5Version) *wantRange {
	r, _ := cnaRange(purlType, item, nil)
	if r == nil {
		return nil
	}
	wr := wantRange{versionType: r.Version.Type, constraint: r.Version.Constraint}
	if r.Fix != nil {
		wr.fix = r.Fix.Version
	}
	return &wr
}

// the bound check allows only letters, digits and ". _ + -", so "/", quotes, "~ ^ !" and other runes the lenient
// formats would accept are dropped in every ecosystem
func TestCNARanges_boundCharacters(t *testing.T) {
	item := func(v, lt, lte string, changes ...unmarshal.CVE5Change) unmarshal.CVE5Version {
		return unmarshal.CVE5Version{Version: v, LessThan: lt, LessThanOrEqual: lte, Status: "affected", Changes: changes}
	}
	tests := []struct {
		name string
		item unmarshal.CVE5Version
	}{
		{"comment marker in a lower bound", item("1.0//", "2.0", "")},
		{"comment marker in an upper bound", item("1.0", "2.0//", "")},
		{"block comment in an upper bound", item("1.0", "2.0/*x*/", "")},
		{"URL as a lower bound", item("https://github.com/x/y/releases/tag/1.0", "2.0", "")},
		{"quoted zero lower bound with a star upper bound", item(`"0"`, "*", "")},
		{"quoted lower bound", item(`"1.0"`, "2.0", "")},
		{"quoted upper bound", item("1.0", `"2.0"`, "")},
		{"caret lower bound", item("^1.0", "2.0", "")},
		{"tilde lower bound", item("~1.0", "2.0", "")},
		{"bang lower bound", item("!1.0", "2.0", "")},
		{"zero-width space in an upper bound", item("1.0", "2.0\u200b", "")},
		{"fullwidth semicolon in an upper bound", item("1.0", "2.0；9", "")},
		{"fullwidth pipes in an upper bound", item("1.0", "2.0｜｜99", "")},
		{"comment marker in a change", item("1.0", "2.0", "", unmarshal.CVE5Change{At: "3.0//", Status: "unaffected"})},
	}
	for _, purlType := range cnaPurlTypes {
		for _, tt := range tests {
			t.Run(purlType+" "+tt.name, func(t *testing.T) {
				require.Nil(t, cnaRangeSummary(purlType, tt.item))
			})
		}
	}

	t.Run("allowed characters are kept", func(t *testing.T) {
		require.Equal(t, &wantRange{"npm", ">= 1.0.0-rc.1+build.2, < 2.0.0", "2.0.0"}, cnaRangeSummary("npm", item("1.0.0-rc.1+build.2", "2.0.0", "")))
	})
}

// a lower bound with no digit other than 0 is a placeholder for "from the beginning" in every ecosystem
func TestCNARanges_placeholderLowerBounds(t *testing.T) {
	lowers := []string{"0", "0.0.0", "n/a", "N/A", "0.0.0-0", "0-0", "0.0.0-alpha", "0.dev0", "v0", "V0", "v0.0.0", "0.0.0.0"}
	for _, purlType := range cnaPurlTypes {
		for _, lower := range lowers {
			t.Run(purlType+" "+lower, func(t *testing.T) {
				item := unmarshal.CVE5Version{Version: lower, Status: "affected"}

				item.LessThan = "*"
				require.Nil(t, cnaRangeSummary(purlType, item), "no bound on either side")

				item.LessThan = ""
				require.Nil(t, cnaRangeSummary(purlType, item), "no bound on either side")

				item.LessThan = "2.0"
				require.Equal(t, &wantRange{purlType, "< 2.0", "2.0"}, cnaRangeSummary(purlType, item))
			})
		}
	}

	t.Run("a v prefix on a real lower bound is kept", func(t *testing.T) {
		item := unmarshal.CVE5Version{Version: "v1.0.0", LessThan: "v2.0.0", Status: "affected"}
		require.Equal(t, &wantRange{"golang", ">= v1.0.0, < v2.0.0", "v2.0.0"}, cnaRangeSummary("golang", item))
	})

	t.Run("a pseudo-version that sorts below 0 is a real lower bound", func(t *testing.T) {
		// CVE-2022-41721's golang entry
		item := unmarshal.CVE5Version{Version: "0.0.0-20220524220425-1d687d428aca", LessThan: "0.1.1-0.20221104162952-702349b0e862", Status: "affected"}
		require.Equal(t, &wantRange{"golang", ">= 0.0.0-20220524220425-1d687d428aca, < 0.1.1-0.20221104162952-702349b0e862", "0.1.1-0.20221104162952-702349b0e862"}, cnaRangeSummary("golang", item))
	})
}

func TestFilterCNAConfigurations_bounds(t *testing.T) {
	type bounds struct{ startIncl, startExcl, endIncl, endExcl string }
	ptr := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	match := func(criteria string, b bounds) nvd.CpeMatch {
		return nvd.CpeMatch{
			Criteria:              criteria,
			Vulnerable:            true,
			VersionStartIncluding: ptr(b.startIncl),
			VersionStartExcluding: ptr(b.startExcl),
			VersionEndIncluding:   ptr(b.endIncl),
			VersionEndExcluding:   ptr(b.endExcl),
		}
	}
	const anyVersion = "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"

	tests := []struct {
		name     string
		criteria string
		in       bounds
		want     *bounds // nil when the match is dropped
	}{
		{name: "real range is kept", in: bounds{startIncl: "1.0", endExcl: "2.0"}, want: &bounds{startIncl: "1.0", endExcl: "2.0"}},
		{name: "start-only 0", in: bounds{startIncl: "0"}},
		{name: "start-only 0.0.0", in: bounds{startIncl: "0.0.0"}},
		{name: "start-only v0", in: bounds{startIncl: "v0"}},
		{name: "start-only 0.0.0-0", in: bounds{startIncl: "0.0.0-0"}},
		{name: "start-only 0.dev0", in: bounds{startIncl: "0.dev0"}},
		{name: "start-only 0.0.0.0", in: bounds{startIncl: "0.0.0.0"}},
		{name: "start-only exclusive 0", in: bounds{startExcl: "0"}},
		{name: "start-only n/a", in: bounds{startIncl: "n/a"}},
		{name: "placeholder start with an end bound", in: bounds{startIncl: "0", endExcl: "2.0"}, want: &bounds{endExcl: "2.0"}},
		{name: "n/a start with an exclusive end bound", in: bounds{startIncl: "n/a", endExcl: "2.0"}, want: &bounds{endExcl: "2.0"}},
		{name: "N/A start with an inclusive end bound", in: bounds{startIncl: "N/A", endIncl: "2.0"}, want: &bounds{endIncl: "2.0"}},
		{name: "placeholder start on a CPE with a version", criteria: "cpe:2.3:a:acme:widget:1.2:*:*:*:*:*:*:*", in: bounds{startIncl: "0"}, want: &bounds{}},
		{name: "comment marker in a start bound", in: bounds{startIncl: "1.0//", endExcl: "2.0"}},
		{name: "URL as a start bound", in: bounds{startIncl: "https://github.com/x/y/releases/tag/1.0", endExcl: "2.0"}},
		{name: "quoted zero start bound", in: bounds{startIncl: `"0"`}},
		{name: "quoted start bound", in: bounds{startIncl: `"1.0"`, endExcl: "2.0"}},
		{name: "caret start bound", in: bounds{startIncl: "^1.0", endExcl: "2.0"}},
		{name: "tilde start bound", in: bounds{startIncl: "~1.0", endExcl: "2.0"}},
		{name: "bang start bound", in: bounds{startIncl: "!1.0", endExcl: "2.0"}},
		{name: "zero-width space in an end bound", in: bounds{startIncl: "1.0", endExcl: "2.0\u200b"}},
		{name: "fullwidth semicolon in an end bound", in: bounds{startIncl: "1.0", endExcl: "2.0；9"}},
		{name: "fullwidth pipes in an end bound", in: bounds{startIncl: "1.0", endExcl: "2.0｜｜99"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			criteria := tt.criteria
			if criteria == "" {
				criteria = anyVersion
			}
			cfgs := []nvd.Configuration{{Nodes: []nvd.Node{{CpeMatch: []nvd.CpeMatch{match(criteria, tt.in)}}}}}
			got := filterCNAConfigurations("CVE-2026-00001", cfgs)
			if tt.want == nil {
				require.Empty(t, got)
				return
			}
			require.Len(t, got, 1)
			require.Len(t, got[0].Nodes, 1)
			require.Equal(t, []nvd.CpeMatch{match(criteria, *tt.want)}, got[0].Nodes[0].CpeMatch)
		})
	}
}

func TestNewIndex_recordsWithoutACVEIDDoNotCountAsDecoded(t *testing.T) {
	noID := cve5Envelope(t, "2026/cve-2026-00002", []byte(`{"cveMetadata": {"state": "PUBLISHED"}, "containers": {}}`))
	renamed := cve5Envelope(t, "2026/cve-2026-00003", []byte(`{"metadata": {"cveId": "CVE-2026-00003"}, "containers": {}}`))

	idx, err := NewIndex(openers(cve5Opener(t, "CVE-2026-85091"), noID, renamed))
	require.NoError(t, err)
	require.Equal(t, 3, idx.count)
	require.Equal(t, 1, idx.decoded)

	idx, err = NewIndex(openers(noID, renamed))
	require.ErrorContains(t, err, "none of the 2 records decode under a supported schema")
	require.Nil(t, idx)
}

func TestNewIndex_noKeptRecordIsAnError(t *testing.T) {
	// CVE-2026-13500 decodes but names only a vendor and product, so nothing is kept
	idx, err := NewIndex(openers(cve5Opener(t, "CVE-2026-13500")))
	require.ErrorContains(t, err, "none of the 1 decoded records has CNA data")
	require.Nil(t, idx)
}

func TestWithCNAPackages_keepsEarlierFixDates(t *testing.T) {
	// CVE-2026-66055: the lookup row for ApacheThrift was dated 2026-10-08 by the nvd provider, and the CNA row for
	// the same fix by cve5's first run on 2026-11-30
	handle := func(fixVersion, date string) db.AffectedPackageHandle {
		fix := &db.Fix{Version: fixVersion, State: db.FixedStatus}
		if date != "" {
			fix.Detail = &db.FixDetail{Available: &db.FixAvailability{Date: internal.ParseTime(date), Kind: "first-observed"}}
		}
		return db.AffectedPackageHandle{
			Package:   &db.Package{Ecosystem: "dotnet", Name: "apachethrift"},
			BlobValue: &db.PackageBlob{Ranges: []db.Range{{Version: db.Version{Constraint: "< " + fixVersion}, Fix: fix}}},
		}
	}

	tests := []struct {
		name     string
		lookup   db.AffectedPackageHandle
		cna      db.AffectedPackageHandle
		wantDate string
	}{
		{name: "earlier lookup date wins", lookup: handle("0.25.0", "2026-10-08"), cna: handle("0.25.0", "2026-11-30"), wantDate: "2026-10-08"},
		{name: "lookup date fills an undated CNA fix", lookup: handle("0.25.0", "2026-10-08"), cna: handle("0.25.0", ""), wantDate: "2026-10-08"},
		{name: "earlier CNA date is kept", lookup: handle("0.25.0", "2026-11-30"), cna: handle("0.25.0", "2026-10-08"), wantDate: "2026-10-08"},
		{name: "undated lookup fix changes nothing", lookup: handle("0.25.0", ""), cna: handle("0.25.0", "2026-11-30"), wantDate: "2026-11-30"},
		{name: "another fix version is not carried", lookup: handle("0.24.0", "2026-10-08"), cna: handle("0.25.0", "2026-11-30"), wantDate: "2026-11-30"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withCNAPackages([]db.AffectedPackageHandle{tt.lookup}, []db.AffectedPackageHandle{tt.cna}, cnaContainer)
			fix := tt.cna.BlobValue.Ranges[0].Fix
			require.NotNil(t, fix.Detail)
			require.Equal(t, tt.wantDate, fix.Detail.Available.Date.Format("2006-01-02"))
		})
	}
}

func TestWithCNAPackages_datesEveryCNAHandleForThePackage(t *testing.T) {
	// CVE-2019-15002: the anchoreadp entries for Jira Server and Jira Data Center both name jira-core
	handle := func(date string) db.AffectedPackageHandle {
		return db.AffectedPackageHandle{
			Package: &db.Package{Ecosystem: "java-archive", Name: "com.atlassian.jira:jira-core"},
			BlobValue: &db.PackageBlob{Ranges: []db.Range{{
				Version: db.Version{Constraint: ">= 7.6.4, < 8.1.0"},
				Fix: &db.Fix{Version: "8.1.0", State: db.FixedStatus, Detail: &db.FixDetail{
					Available: &db.FixAvailability{Date: internal.ParseTime(date), Kind: "first-observed"},
				}},
			}}},
		}
	}

	cna := []db.AffectedPackageHandle{handle("2026-11-30"), handle("2026-11-30")}
	kept, _, _ := withCNAPackages([]db.AffectedPackageHandle{handle("2025-09-04")}, cna, anchoreADPContainer)
	require.Empty(t, kept)
	for _, h := range cna {
		require.Equal(t, "2025-09-04", h.BlobValue.Ranges[0].Fix.Detail.Available.Date.Format("2006-01-02"))
	}
}

func TestWithCNAPackages_keepsLookupRowWithOtherRanges(t *testing.T) {
	handle := func(constraints ...string) db.AffectedPackageHandle {
		var ranges []db.Range
		for _, c := range constraints {
			ranges = append(ranges, db.Range{Version: db.Version{Constraint: c}})
		}
		return db.AffectedPackageHandle{
			Package:   &db.Package{Ecosystem: "java-archive", Name: "com.atlassian.confluence:confluence"},
			BlobValue: &db.PackageBlob{Ranges: ranges},
		}
	}

	const (
		added   = "added package java-archive:com.atlassian.confluence:confluence from cna affected[]"
		dropped = "dropped CPE lookup package java-archive:com.atlassian.confluence:confluence: cna affected[] states the same ranges"
	)

	tests := []struct {
		name        string
		lookup      db.AffectedPackageHandle
		cna         []db.AffectedPackageHandle
		wantLookup  bool
		wantChanges []string
	}{
		{name: "same ranges drop the lookup row", lookup: handle("< 3.13.2"), cna: []db.AffectedPackageHandle{handle("< 3.13.2")}, wantLookup: false, wantChanges: []string{added, dropped}},
		{name: "ranges stated across CNA rows drop the lookup row", lookup: handle("= 8.7.1", "= 8.7.2"), cna: []db.AffectedPackageHandle{handle("= 8.7.1"), handle("= 8.7.2", "= 8.8.0")}, wantLookup: false, wantChanges: []string{added, dropped}},
		// CVE-2024-21683: NVD lists 7.20.x, which the CNA's ranges leave out
		{name: "a range the CNA does not state keeps the lookup row", lookup: handle(">= 7.20.0, <= 7.20.3", ">= 8.0.0, <= 8.0.4"), cna: []db.AffectedPackageHandle{handle(">= 5.2, < 7.19.22", ">= 8, < 8.5.9")}, wantLookup: true, wantChanges: []string{added + ` with ranges ">= 5.2, < 7.19.22", ">= 8, < 8.5.9"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kept, dropped, changes := withCNAPackages([]db.AffectedPackageHandle{tt.lookup}, tt.cna, cnaContainer)
			require.Equal(t, tt.wantChanges, changes)
			if tt.wantLookup {
				require.Len(t, kept, 1)
				require.Same(t, tt.lookup.BlobValue, kept[0].BlobValue)
				require.Empty(t, dropped)
				return
			}
			require.Empty(t, kept)
			require.Len(t, dropped, 1)
			require.Same(t, tt.lookup.BlobValue, dropped[0].BlobValue)
		})
	}
}

// CVE-2026-47392: NVD has no configurations, so the CPE rows come from the `anchoreadp` cpeApplicability, whose
// praison:praisonai match gives a lookup row for python/praisonai. The anchoreadp affected[] states the same range, so
// the lookup row is dropped and rides on the CNA row, for the nvd package merge to write back.
func TestTransform_anchoreADPLookupRowRidesOnTheCNARow(t *testing.T) {
	cfg := defaultConfig()
	cfg.CNA = newTestIndex(t, "CVE-2026-47392")
	vulns := loadFixture(t, "testdata/cna/nvd/CVE-2026-47392.json")
	require.Len(t, vulns, 1)
	entries, err := Transformer(cfg)(vulns[0], inputProviderState("nvd"))
	require.NoError(t, err)
	require.Len(t, entries, 1)

	var restated []string
	for _, rel := range entries[0].Data.(transformers.RelatedEntries).Related {
		switch r := rel.(type) {
		case db.AffectedPackageHandle:
			t.Errorf("no lookup row is written on its own: %s", r.String())
		case transformers.CNAAffectedPackage:
			for _, h := range r.Restated {
				restated = append(restated, packageLabel(r.Handle)+" carries "+h.String())
			}
		}
	}
	require.Equal(t, []string{
		`python:praisonai carries package(ranges={python < 4.6.40} (fixed in 4.6.40), cves=CVE-2026-47392, os=0, pkg="python/praisonai (cpe:2.3:a:praison:praisonai:*:*:*:*:*:python:*:*)", vuln=0)`,
	}, restated)
}

func TestSplitCNAPackages_lookupRowsFromTheCNAAreCNARows(t *testing.T) {
	handle := func(name, constraint string) db.AffectedPackageHandle {
		return db.AffectedPackageHandle{
			Package:   &db.Package{Ecosystem: "python", Name: name},
			BlobValue: &db.PackageBlob{Ranges: []db.Range{{Version: db.Version{Constraint: constraint}}}},
		}
	}
	lookup := []db.AffectedPackageHandle{handle("a", "< 1.0"), handle("b", "< 2.0")}
	cna := []db.AffectedPackageHandle{handle("b", "< 2.0")}

	// from NVD's configurations: a stays as it is, and b, which the CNA restates, rides on the CNA row
	kept, added, restated, _ := splitCNAPackages(lookup, cna, cnaContainer, false)
	require.Equal(t, lookup[:1], kept)
	require.Equal(t, cna, added)
	require.Equal(t, map[string][]db.AffectedPackageHandle{"python:b": lookup[1:]}, restated)

	// from the CNA's cpeApplicability: a is a CNA row too, and b is the CNA's own data, so nothing rides
	kept, added, restated, _ = splitCNAPackages(lookup, cna, cnaContainer, true)
	require.Empty(t, kept)
	require.Equal(t, []db.AffectedPackageHandle{lookup[0], cna[0]}, added)
	require.Empty(t, restated)
}
