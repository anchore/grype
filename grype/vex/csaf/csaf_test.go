package csaf

import (
	"reflect"
	"testing"

	"github.com/gocsaf/csaf/v3/csaf"
)

func Test_advisoryMatch_statement(t *testing.T) {
	type fields struct {
		Vulnerability *csaf.Vulnerability
		ProductID     csaf.ProductID
	}
	tests := []struct {
		name   string
		fields fields
		want   string
	}{
		{
			name: "no vulnerability",
			fields: fields{
				Vulnerability: nil,
				ProductID:     "SPB-00260",
			},
			want: "",
		},
		{
			name: "no flags or threats",
			fields: fields{
				Vulnerability: &csaf.Vulnerability{
					CVE: &[]csaf.CVE{"CVE-1234-5678"}[0],
				},
				ProductID: "SPB-00260",
			},
			want: "",
		},
		{
			name: "flag with label",
			fields: fields{
				Vulnerability: &csaf.Vulnerability{
					CVE: &[]csaf.CVE{"CVE-1234-5678"}[0],
					Flags: []*csaf.Flag{{
						ProductIds: &csaf.Products{&[]csaf.ProductID{"SPB-00260"}[0]},
						Label:      &[]csaf.FlagLabel{"vulnerable_code_not_present"}[0],
					}},
				},
				ProductID: "SPB-00260",
			},
			want: "vulnerable_code_not_present",
		},
		{
			name: "flag with label, different product ID",
			fields: fields{
				Vulnerability: &csaf.Vulnerability{
					CVE: &[]csaf.CVE{"CVE-1234-5678"}[0],
					Flags: []*csaf.Flag{{
						ProductIds: &csaf.Products{&[]csaf.ProductID{"SPB-00260"}[0]},
						Label:      &[]csaf.FlagLabel{"vulnerable_code_not_present"}[0],
					}},
				},
				ProductID: "SPB-00261",
			},
			want: "",
		},
		{
			name: "threat with details",
			fields: fields{
				Vulnerability: &csaf.Vulnerability{
					CVE: &[]csaf.CVE{"CVE-1234-5678"}[0],
					Threats: []*csaf.Threat{{
						Category:   &[]csaf.ThreatCategory{csaf.CSAFThreatCategoryImpact}[0],
						Details:    &[]string{"Class with vulnerable code was removed before shipping"}[0],
						ProductIds: &csaf.Products{&[]csaf.ProductID{"SPB-00260"}[0]},
					}},
				},
				ProductID: "SPB-00260",
			},
			want: "Class with vulnerable code was removed before shipping",
		},
		{
			name: "threat with details, different product ID",
			fields: fields{
				Vulnerability: &csaf.Vulnerability{
					CVE: &[]csaf.CVE{"CVE-1234-5678"}[0],
					Threats: []*csaf.Threat{{
						Category:   &[]csaf.ThreatCategory{csaf.CSAFThreatCategoryImpact}[0],
						Details:    &[]string{"Class with vulnerable code was removed before shipping"}[0],
						ProductIds: &csaf.Products{&[]csaf.ProductID{"SPB-00260"}[0]},
					}},
				},
				ProductID: "SPB-00261",
			},
			want: "",
		},
	}
	t.Parallel()
	for _, testToRun := range tests {
		test := testToRun
		t.Run(test.name, func(tt *testing.T) {
			tt.Parallel()
			m := &advisoryMatch{
				Vulnerability: test.fields.Vulnerability,
				ProductID:     test.fields.ProductID,
			}
			if got := m.statement(); got != test.want {
				tt.Errorf("advisoryMatch.statement() = %v, want %v", got, test.want)
			}
		})
	}
}

func Test_advisories_matches(t *testing.T) {
	sampleAdv := &csaf.Advisory{
		ProductTree: &csaf.ProductTree{
			Branches: csaf.Branches{
				&[]csaf.Branch{{
					Branches: csaf.Branches{
						&[]csaf.Branch{{
							Category: &[]csaf.BranchCategory{csaf.CSAFBranchCategoryProductVersion}[0],
							Name:     &[]string{"2.6.0"}[0],
							Product: &csaf.FullProductName{
								Name:      &[]string{"Spring Boot 2.6.0"}[0],
								ProductID: &[]csaf.ProductID{"SPB-00260"}[0],
								ProductIdentificationHelper: &[]csaf.ProductIdentificationHelper{{
									PURL: &[]csaf.PURL{"pkg:apk/alpine/libssl3@3.0.8-r3"}[0],
								}}[0],
							},
						}}[0],
					},
					Category: &[]csaf.BranchCategory{csaf.CSAFBranchCategoryProductName}[0],
					Name:     &[]string{"Spring"}[0],
				}}[0],
			},
		},
		Vulnerabilities: []*csaf.Vulnerability{{
			CVE: &[]csaf.CVE{"CVE-1234-5678"}[0],
			ProductStatus: &[]csaf.ProductStatus{{
				KnownNotAffected: &csaf.Products{
					&[]csaf.ProductID{"SPB-00260"}[0],
				},
			}}[0],
		}},
	}

	type args struct {
		vulnID string
		purl   string
	}
	tests := []struct {
		name       string
		advisories advisories
		args       args
		want       *advisoryMatch
	}{
		{
			name:       "no advisories",
			advisories: advisories{},
			args:       args{vulnID: "CVE-1234-5678", purl: "pkg:apk/alpine/libssl3@3.0.8-r3"},
			want:       nil,
		},
		{
			name:       "no matching advisory",
			advisories: advisories{sampleAdv},
			args:       args{vulnID: "CVE-1234-5678", purl: "pkg:apk/alpine/libcrypto3@3.0.8-r3"},
			want:       nil,
		},
		{
			name:       "advisory matches vulnerability for given pURL",
			advisories: advisories{sampleAdv},
			args:       args{vulnID: "CVE-1234-5678", purl: "pkg:apk/alpine/libssl3@3.0.8-r3"},
			want: &advisoryMatch{
				Vulnerability: &csaf.Vulnerability{
					CVE: &[]csaf.CVE{"CVE-1234-5678"}[0],
					ProductStatus: &[]csaf.ProductStatus{{
						KnownNotAffected: &csaf.Products{
							&[]csaf.ProductID{"SPB-00260"}[0],
						},
					}}[0],
				},
				ProductID: "SPB-00260",
				Status:    knownNotAffected,
			},
		},
	}
	t.Parallel()
	for _, testToRun := range tests {
		test := testToRun
		t.Run(test.name, func(tt *testing.T) {
			tt.Parallel()
			if got := test.advisories.matches(test.args.vulnID, test.args.purl); !reflect.DeepEqual(got, test.want) {
				tt.Errorf("advisories.matches() = %v, want %v", got, test.want)
			}
		})
	}
}

func Test_advisoryIndex_ParityWithLinearMatches(t *testing.T) {
	t.Parallel()

	fpnPURL := csaf.PURL("pkg:apk/alpine/fpn-pkg@1.0.0")
	branchPURL := csaf.PURL("pkg:apk/alpine/branch-pkg@2.0.0")
	relPURL := csaf.PURL("pkg:apk/alpine/rel-pkg@3.0.0")
	fpnID := csaf.ProductID("PID-FPN")
	branchID := csaf.ProductID("PID-BRANCH")
	relID := csaf.ProductID("PID-REL")
	cve1 := csaf.CVE("CVE-2024-0001")
	cve2 := csaf.CVE("CVE-2024-0002")
	cveNilStatus := csaf.CVE("CVE-2024-0003")

	adv1 := &csaf.Advisory{
		ProductTree: &csaf.ProductTree{
			FullProductNames: &csaf.FullProductNames{
				{
					ProductID: &fpnID,
					ProductIdentificationHelper: &csaf.ProductIdentificationHelper{
						PURL: &fpnPURL,
					},
				},
			},
			Branches: csaf.Branches{
				{
					Branches: csaf.Branches{
						{
							Product: &csaf.FullProductName{
								ProductID: &branchID,
								ProductIdentificationHelper: &csaf.ProductIdentificationHelper{
									PURL: &branchPURL,
								},
							},
						},
					},
				},
			},
			RelationShips: &csaf.Relationships{
				{
					FullProductName: &csaf.FullProductName{
						ProductID: &relID,
						ProductIdentificationHelper: &csaf.ProductIdentificationHelper{
							PURL: &relPURL,
						},
					},
				},
			},
		},
		Vulnerabilities: []*csaf.Vulnerability{
			{
				CVE: &cve1,
				ProductStatus: &csaf.ProductStatus{
					KnownNotAffected: &csaf.Products{&fpnID, &branchID, &relID},
				},
			},
			{
				CVE:           &cveNilStatus,
				ProductStatus: nil,
			},
		},
	}

	adv2 := &csaf.Advisory{
		ProductTree: &csaf.ProductTree{
			FullProductNames: &csaf.FullProductNames{
				{
					ProductID: &fpnID,
					ProductIdentificationHelper: &csaf.ProductIdentificationHelper{
						PURL: &fpnPURL,
					},
				},
			},
		},
		Vulnerabilities: []*csaf.Vulnerability{
			{
				CVE: &cve1,
				ProductStatus: &csaf.ProductStatus{
					KnownAffected: &csaf.Products{&fpnID},
				},
			},
			{
				CVE: &cve2,
				ProductStatus: &csaf.ProductStatus{
					Fixed: &csaf.Products{&fpnID},
				},
			},
		},
	}

	advNilTree := &csaf.Advisory{
		ProductTree: nil,
		Vulnerabilities: []*csaf.Vulnerability{
			{
				CVE: &cve2,
				ProductStatus: &csaf.ProductStatus{
					Fixed: &csaf.Products{&fpnID},
				},
			},
		},
	}

	advs := advisories{adv1, adv2}
	idx := advs.buildIndex()
	advsWithNil := advisories{nil, advNilTree, adv1, adv2}
	idxWithNil := advsWithNil.buildIndex()

	cases := []struct {
		name      string
		vulnID    string
		purl      string
		wantMatch bool
		wantID    csaf.ProductID
		wantSt    status
	}{
		{name: "full product name hit", vulnID: "CVE-2024-0001", purl: string(fpnPURL), wantMatch: true, wantID: fpnID, wantSt: knownNotAffected},
		{name: "nested branch hit", vulnID: "CVE-2024-0001", purl: string(branchPURL), wantMatch: true, wantID: branchID, wantSt: knownNotAffected},
		{name: "relationship hit", vulnID: "CVE-2024-0001", purl: string(relPURL), wantMatch: true, wantID: relID, wantSt: knownNotAffected},
		{name: "second advisory hit", vulnID: "CVE-2024-0002", purl: string(fpnPURL), wantMatch: true, wantID: fpnID, wantSt: fixed},
		{name: "wrong purl miss", vulnID: "CVE-2024-0001", purl: "pkg:apk/alpine/other@1.0.0", wantMatch: false},
		{name: "wrong cve miss", vulnID: "CVE-2024-9999", purl: string(fpnPURL), wantMatch: false},
		{name: "nil product status safe", vulnID: "CVE-2024-0003", purl: string(fpnPURL), wantMatch: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gotIdx := idx.matches(tc.vulnID, tc.purl)
			gotIdxNil := idxWithNil.matches(tc.vulnID, tc.purl)
			if !reflect.DeepEqual(gotIdx, gotIdxNil) {
				t.Errorf("nil tree/advisory altered result for (%s, %s): %+v vs %+v", tc.vulnID, tc.purl, gotIdx, gotIdxNil)
			}
			if tc.name != "nil product status safe" {
				gotLinear := advs.matches(tc.vulnID, tc.purl)
				if !reflect.DeepEqual(gotIdx, gotLinear) {
					t.Errorf("parity mismatch for (%s, %s): index=%+v linear=%+v", tc.vulnID, tc.purl, gotIdx, gotLinear)
				}
			}
			if !tc.wantMatch {
				if gotIdx != nil {
					t.Errorf("expected nil match, got %+v", gotIdx)
				}
				return
			}
			if gotIdx == nil {
				t.Fatalf("expected match, got nil")
			}
			if gotIdx.ProductID != tc.wantID || gotIdx.Status != tc.wantSt {
				t.Errorf("got (%s, %s), want (%s, %s)", gotIdx.ProductID, gotIdx.Status, tc.wantID, tc.wantSt)
			}
		})
	}
}

func Test_advisoryIndex_NilSafetyAndCast(t *testing.T) {
	t.Parallel()

	var nilIdx *advisoryIndex
	if got := nilIdx.matches("CVE-2024-0001", "pkg:apk/alpine/a@1"); got != nil {
		t.Errorf("expected nil from nil advisoryIndex, got %+v", got)
	}

	advs := advisories{}
	if _, ok := asAdvisoryIndex(advs); !ok {
		t.Errorf("expected asAdvisoryIndex to accept plain advisories")
	}
	if _, ok := asAdvisoryIndex(advs.buildIndex()); !ok {
		t.Errorf("expected asAdvisoryIndex to accept *advisoryIndex")
	}
	if _, ok := asAdvisoryIndex("not-an-advisory"); ok {
		t.Errorf("expected asAdvisoryIndex to reject invalid type")
	}
}
