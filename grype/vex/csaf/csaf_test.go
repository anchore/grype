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

func Test_advisories_matches_purlSemantics(t *testing.T) {
	newAdvisory := func(productPURL string) *csaf.Advisory {
		return &csaf.Advisory{
			ProductTree: &csaf.ProductTree{
				Branches: csaf.Branches{
					&[]csaf.Branch{{
						Product: &csaf.FullProductName{
							Name:      &[]string{"test product"}[0],
							ProductID: &[]csaf.ProductID{"PROD-1"}[0],
							ProductIdentificationHelper: &[]csaf.ProductIdentificationHelper{{
								PURL: &[]csaf.PURL{csaf.PURL(productPURL)}[0],
							}}[0],
						},
					}}[0],
				},
			},
			Vulnerabilities: []*csaf.Vulnerability{{
				CVE: &[]csaf.CVE{"CVE-2026-1234"}[0],
				ProductStatus: &[]csaf.ProductStatus{{
					Fixed: &csaf.Products{&[]csaf.ProductID{"PROD-1"}[0]},
				}}[0],
			}},
		}
	}

	tests := []struct {
		name        string
		productPURL string
		identifiers []string
		wantMatch   bool
	}{
		{
			name:        "versionless RPM product matches versioned package",
			productPURL: "pkg:rpm/redhat/glibc",
			identifiers: []string{"pkg:rpm/redhat/glibc@2.34-60.el9?arch=x86_64&distro=rhel-9"},
			wantMatch:   true,
		},
		{
			name:        "arch-qualified product matches package with additional qualifiers",
			productPURL: "pkg:rpm/redhat/glibc@2.34-60.el9?arch=x86_64",
			identifiers: []string{"pkg:rpm/redhat/glibc@2.34-60.el9?arch=x86_64&distro=rhel-9"},
			wantMatch:   true,
		},
		{
			name:        "different RPM version does not match",
			productPURL: "pkg:rpm/redhat/glibc@2.34-60.el9",
			identifiers: []string{"pkg:rpm/redhat/glibc@2.34-60.el10"},
			wantMatch:   false,
		},
		{
			name:        "versionless OCI product matches image digest identifier",
			productPURL: "pkg:oci/ubi-minimal@sha256%3Aabc123",
			identifiers: []string{"pkg:oci/ubi-minimal@sha256%3Aabc123?repository_url=registry.access.redhat.com%2Fubi9%2Fubi-minimal"},
			wantMatch:   true,
		},
		{
			name:        "image identifier or package identifier can match",
			productPURL: "pkg:rpm/redhat/glibc@2.34-60.el9",
			identifiers: []string{"pkg:oci/ubi-minimal@sha256%3Aabc123", "pkg:rpm/redhat/glibc@2.34-60.el9"},
			wantMatch:   true,
		},
	}

	for _, testToRun := range tests {
		t.Run(testToRun.name, func(t *testing.T) {
			advs := advisories{newAdvisory(testToRun.productPURL)}
			got := advs.matches("CVE-2026-1234", testToRun.identifiers...)
			if (got != nil) != testToRun.wantMatch {
				t.Fatalf("advisories.matches() match = %v, want %v", got != nil, testToRun.wantMatch)
			}
		})
	}
}
