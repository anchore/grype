package nvd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/stretchr/testify/require"

	"github.com/anchore/go-logger"
	"github.com/anchore/go-logger/adapter/discard"
	logrusadapter "github.com/anchore/go-logger/adapter/logrus"
	"github.com/anchore/grype/grype/db/data"
	"github.com/anchore/grype/grype/db/internal/provider/unmarshal"
	"github.com/anchore/grype/grype/db/internal/provider/unmarshal/nvd"
	"github.com/anchore/grype/grype/db/provider"
	db "github.com/anchore/grype/grype/db/v6"
	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/build/transformers"
	"github.com/anchore/grype/internal/log"
)

var (
	timeVal = time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC)
	listing = provider.File{
		Path:      "some",
		Digest:    "123456",
		Algorithm: "sha256",
	}
)

func inputProviderState(name string) provider.State {
	return provider.State{
		Provider:  name,
		Version:   12,
		Processor: "vunnel@1.2.3",
		Timestamp: timeVal,
		Listing:   &listing,
	}
}

func expectedProvider(name string) *db.Provider {
	return &db.Provider{
		ID:           name,
		Version:      "12",
		Processor:    "vunnel@1.2.3",
		DateCaptured: &timeVal,
		InputDigest:  "sha256:123456",
	}
}

func TestTransform(t *testing.T) {
	tests := []struct {
		name     string
		fixture  string
		config   Config
		provider string
		want     []transformers.RelatedEntries
	}{
		{
			name:     "basic version range",
			fixture:  "testdata/version-range.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2018-5487",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2018, 7, 5, 13, 52, 30, 627000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2018, 5, 24, 14, 29, 0, 390000000, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2018-5487",
							Assigners:   []string{"security-alert@netapp.com"},
							Description: "NetApp OnCommand Unified Manager for Linux versions 7.2 through 7.3 ship with the Java Management Extension Remote Method Invocation (JMX RMI) service bound to the network, and are susceptible to unauthenticated remote code execution.",
							References: []db.Reference{
								{
									URL: "https://nvd.nist.gov/vuln/detail/CVE-2018-5487",
								},
								{
									URL:  "https://security.netapp.com/advisory/ntap-20180523-0001/",
									Tags: []string{"patch", "vendor-advisory"},
								},
							},
							Severities: []db.Severity{
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
										Version: "3.0",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "AV:N/AC:L/Au:N/C:P/I:P/A:P",
										Version: "2.0",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
								{
									Scheme: "CVSS",
									Value: db.CVSSSeverity{
										Vector:  "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
										Version: "4.0",
									},
									Source: "security@zabbix.com",
									Rank:   2,
								},
							},
						},
					},
					Related: relatedEntries(
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2018-5487"},
								Qualifiers: &db.PackageQualifiers{
									PlatformCPEs: []string{"cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"},
								},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: ">= 7.2, <= 7.3",
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "netapp",
								Product: "oncommand_unified_manager",
							},
						},
						db.CWEHandle{
							CVE:    "CVE-2018-5487",
							CWE:    "CWE-20",
							Source: "nvd@nist.gov",
							Type:   "Primary",
						},
					),
				},
			},
		},
		{
			name:     "with fix version information",
			fixture:  "testdata/fix-version.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2018-5487",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2018, 7, 5, 13, 52, 30, 627000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2018, 5, 24, 14, 29, 0, 390000000, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2018-5487",
							Assigners:   []string{"security-alert@netapp.com"},
							Description: "NetApp OnCommand Unified Manager for Linux versions 7.2 through 7.3 ship with the Java Management Extension Remote Method Invocation (JMX RMI) service bound to the network, and are susceptible to unauthenticated remote code execution.",
							References: []db.Reference{
								{
									URL: "https://nvd.nist.gov/vuln/detail/CVE-2018-5487",
								},
								{
									URL:  "https://security.netapp.com/advisory/ntap-20180523-0001/",
									Tags: []string{"patch", "vendor-advisory"},
								},
							},
							Severities: []db.Severity{
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
										Version: "3.0",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "AV:N/AC:L/Au:N/C:P/I:P/A:P",
										Version: "2.0",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
								{
									Scheme: "CVSS",
									Value: db.CVSSSeverity{
										Vector:  "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
										Version: "4.0",
									},
									Source: "security@zabbix.com",
									Rank:   2,
								},
							},
						},
					},
					Related: relatedEntries(
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2018-5487"},
								Qualifiers: &db.PackageQualifiers{
									PlatformCPEs: []string{"cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"},
								},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: ">= 7.2, < 7.3",
										},
										Fix: &db.Fix{
											Version: "7.3",
											State:   db.FixedStatus,
											Detail: &db.FixDetail{ // important! fix detail is associated to the record
												Available: &db.FixAvailability{
													Date: timeRef(time.Date(2018, 5, 23, 0, 0, 0, 0, time.UTC)),
													Kind: "advisory",
												},
											},
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "netapp",
								Product: "oncommand_unified_manager",
							},
						},
						db.CWEHandle{
							CVE:    "CVE-2018-5487",
							CWE:    "CWE-20",
							Source: "nvd@nist.gov",
							Type:   "Primary",
						},
					),
				},
			},
		},
		{
			name:     "mismatched fix info",
			fixture:  "testdata/fix-wrong-version.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2018-5487",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2018, 7, 5, 13, 52, 30, 627000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2018, 5, 24, 14, 29, 0, 390000000, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2018-5487",
							Assigners:   []string{"security-alert@netapp.com"},
							Description: "NetApp OnCommand Unified Manager for Linux versions 7.2 through 7.3 ship with the Java Management Extension Remote Method Invocation (JMX RMI) service bound to the network, and are susceptible to unauthenticated remote code execution.",
							References: []db.Reference{
								{
									URL: "https://nvd.nist.gov/vuln/detail/CVE-2018-5487",
								},
								{
									URL:  "https://security.netapp.com/advisory/ntap-20180523-0001/",
									Tags: []string{"patch", "vendor-advisory"},
								},
							},
							Severities: []db.Severity{
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
										Version: "3.0",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "AV:N/AC:L/Au:N/C:P/I:P/A:P",
										Version: "2.0",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
								{
									Scheme: "CVSS",
									Value: db.CVSSSeverity{
										Vector:  "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
										Version: "4.0",
									},
									Source: "security@zabbix.com",
									Rank:   2,
								},
							},
						},
					},
					Related: relatedEntries(
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2018-5487"},
								Qualifiers: &db.PackageQualifiers{
									PlatformCPEs: []string{"cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"},
								},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: ">= 7.2, < 7.3",
										},
										Fix: &db.Fix{
											Version: "7.3",
											State:   db.FixedStatus,
											Detail:  nil, // important! though there is fix info on the record, the versions mismatch, thus the detail is not attached (there is a bug upstream)
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "netapp",
								Product: "oncommand_unified_manager",
							},
						},
						db.CWEHandle{
							CVE:    "CVE-2018-5487",
							CWE:    "CWE-20",
							Source: "nvd@nist.gov",
							Type:   "Primary",
						},
					),
				},
			},
		},
		{
			name:     "single package, multiple distros",
			fixture:  "testdata/single-package-multi-distro.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2018-1000222",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2020, 3, 31, 2, 15, 12, 667000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2018, 8, 20, 20, 29, 1, 347000000, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2018-1000222",
							Assigners:   []string{"cve@mitre.org"},
							Description: "Libgd version 2.2.5 contains a Double Free Vulnerability vulnerability in gdImageBmpPtr Function that can result in Remote Code Execution . This attack appear to be exploitable via Specially Crafted Jpeg Image can trigger double free. This vulnerability appears to have been fixed in after commit ac16bdf2d41724b5a65255d4c28fb0ec46bc42f5.",
							References: []db.Reference{
								{
									URL: "https://nvd.nist.gov/vuln/detail/CVE-2018-1000222",
								},
								{
									URL:  "https://github.com/libgd/libgd/issues/447",
									Tags: []string{"issue-tracking", "third-party-advisory"},
								},
								{
									URL:  "https://lists.debian.org/debian-lts-announce/2019/01/msg00028.html",
									Tags: []string{"mailing-list", "third-party-advisory"},
								},
								{
									URL: "https://lists.fedoraproject.org/archives/list/package-announce@lists.fedoraproject.org/message/3CZ2QADQTKRHTGB2AHD7J4QQNDLBEMM6/",
								},
								{
									URL:  "https://security.gentoo.org/glsa/201903-18",
									Tags: []string{"third-party-advisory"},
								},
								{
									URL:  "https://usn.ubuntu.com/3755-1/",
									Tags: []string{"mitigation", "third-party-advisory"},
								},
							},
							Severities: []db.Severity{
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
										Version: "3.0",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "AV:N/AC:M/Au:N/C:P/I:P/A:P",
										Version: "2.0",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
							},
						},
					},
					Related: relatedEntries(
						// the application package...
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2018-1000222"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: "= 2.2.5",
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "libgd",
								Product: "libgd",
							},
						},
						// ubuntu OS ... (since the default config has all parts enabled, we should see this)
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2018-1000222"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: "= 14.04",
										},
									},
									{
										Version: db.Version{
											Constraint: "= 16.04",
										},
									},
									{
										Version: db.Version{
											Constraint: "= 18.04",
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:            "o",
								Vendor:          "canonical",
								Product:         "ubuntu_linux",
								SoftwareEdition: "lts",
							},
						},
						// debian OS ...  (since the default config has all parts enabled, we should see this)
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2018-1000222"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: "= 8.0",
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "o",
								Vendor:  "debian",
								Product: "debian_linux",
							},
						},
						db.CWEHandle{
							CVE:    "CVE-2018-1000222",
							CWE:    "CWE-415",
							Source: "nvd@nist.gov",
							Type:   "Primary",
						},
					),
				},
			},
		},
		{
			name:     "single package, multiple distros (application types only)",
			fixture:  "testdata/single-package-multi-distro.json",
			provider: "nvd",
			config: func() Config {
				c := defaultConfig()
				c.CPEParts.Remove("h", "o") // important!
				return c
			}(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2018-1000222",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2020, 3, 31, 2, 15, 12, 667000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2018, 8, 20, 20, 29, 1, 347000000, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2018-1000222",
							Assigners:   []string{"cve@mitre.org"},
							Description: "Libgd version 2.2.5 contains a Double Free Vulnerability vulnerability in gdImageBmpPtr Function that can result in Remote Code Execution . This attack appear to be exploitable via Specially Crafted Jpeg Image can trigger double free. This vulnerability appears to have been fixed in after commit ac16bdf2d41724b5a65255d4c28fb0ec46bc42f5.",
							References: []db.Reference{
								{
									URL: "https://nvd.nist.gov/vuln/detail/CVE-2018-1000222",
								},
								{
									URL:  "https://github.com/libgd/libgd/issues/447",
									Tags: []string{"issue-tracking", "third-party-advisory"},
								},
								{
									URL:  "https://lists.debian.org/debian-lts-announce/2019/01/msg00028.html",
									Tags: []string{"mailing-list", "third-party-advisory"},
								},
								{
									URL: "https://lists.fedoraproject.org/archives/list/package-announce@lists.fedoraproject.org/message/3CZ2QADQTKRHTGB2AHD7J4QQNDLBEMM6/",
								},
								{
									URL:  "https://security.gentoo.org/glsa/201903-18",
									Tags: []string{"third-party-advisory"},
								},
								{
									URL:  "https://usn.ubuntu.com/3755-1/",
									Tags: []string{"mitigation", "third-party-advisory"},
								},
							},
							Severities: []db.Severity{
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
										Version: "3.0",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "AV:N/AC:M/Au:N/C:P/I:P/A:P",
										Version: "2.0",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
							},
						},
					},
					Related: relatedEntries(
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2018-1000222"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: "= 2.2.5",
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "libgd",
								Product: "libgd",
							},
						},
						db.CWEHandle{
							CVE:    "CVE-2018-1000222",
							CWE:    "CWE-415",
							Source: "nvd@nist.gov",
							Type:   "Primary",
						},
					),
				},
			},
		},
		{
			name:     "multiple packages, multiple distros",
			fixture:  "testdata/compound-pkg.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2018-10189",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2018, 5, 23, 14, 41, 49, 73000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2018, 4, 17, 20, 29, 0, 410000000, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2018-10189",
							Assigners:   []string{"cve@mitre.org"},
							Description: "An issue was discovered in Mautic 1.x and 2.x before 2.13.0. It is possible to systematically emulate tracking cookies per contact due to tracking the contact by their auto-incremented ID. Thus, a third party can manipulate the cookie value with +1 to systematically assume being tracked as each contact in Mautic. It is then possible to retrieve information about the contact through forms that have progressive profiling enabled.",
							References: []db.Reference{
								{
									URL: "https://nvd.nist.gov/vuln/detail/CVE-2018-10189",
								},
								{
									URL:  "https://github.com/mautic/mautic/releases/tag/2.13.0",
									Tags: []string{"third-party-advisory"},
								},
							},
							Severities: []db.Severity{
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
										Version: "3.0",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "AV:N/AC:L/Au:N/C:P/I:N/A:N",
										Version: "2.0",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
							},
						},
					},
					Related: relatedEntries(
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2018-10189"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: ">= 1.0.0, <= 1.4.1",
										},
										// since the top range operator is <= we cannot infer a fix
									},
									{
										Version: db.Version{
											Constraint: ">= 2.0.0, < 2.13.0",
										},
										Fix: &db.Fix{
											Version: "2.13.0",
											State:   db.FixedStatus,
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "mautic",
								Product: "mautic",
							},
						},
						db.CWEHandle{
							CVE:    "CVE-2018-10189",
							CWE:    "CWE-200",
							Source: "nvd@nist.gov",
							Type:   "Primary",
						},
					),
				},
			},
		},
		{
			name:     "invalid CPE",
			fixture:  "testdata/invalid_cpe.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2015-8978",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2016, 11, 28, 19, 50, 59, 600000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2016, 11, 22, 17, 59, 0, 180000000, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2015-8978",
							Assigners:   []string{"cve@mitre.org"},
							Description: "In Soap Lite (aka the SOAP::Lite extension for Perl) 1.14 and earlier, an example attack consists of defining 10 or more XML entities, each defined as consisting of 10 of the previous entity, with the document consisting of a single instance of the largest entity, which expands to one billion copies of the first entity. The amount of computer memory used for handling an external SOAP call would likely exceed that available to the process parsing the XML.",
							References: []db.Reference{
								{
									URL: "https://nvd.nist.gov/vuln/detail/CVE-2015-8978",
								},
								{
									URL:  "http://cpansearch.perl.org/src/PHRED/SOAP-Lite-1.20/Changes",
									Tags: []string{"vendor-advisory"},
								},
								{
									URL:  "http://www.securityfocus.com/bid/94487",
									Tags: nil,
								},
							},
							Severities: []db.Severity{
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
										Version: "3.0",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "AV:N/AC:L/Au:N/C:N/I:N/A:P",
										Version: "2.0",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
							},
						},
					},
					Related: relatedEntries(
						db.CWEHandle{
							CVE:    "CVE-2015-8978",
							CWE:    "CWE-399",
							Source: "nvd@nist.gov",
							Type:   "Primary",
						},
					), // when we can't parse the CPE we should not add any affected CPE blobs (but we do add the vuln blob and CWE)
				},
			},
		},
		{
			name:     "basic platform CPE",
			fixture:  "testdata/platform-cpe.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2022-26488",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2022, 9, 3, 3, 34, 19, 933000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2022, 3, 10, 17, 47, 45, 383000000, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2022-26488",
							Assigners:   []string{"cve@mitre.org"},
							Description: "In Python before 3.10.3 on Windows, local users can gain privileges because the search path is inadequately secured. The installer may allow a local attacker to add user-writable directories to the system search path. To exploit, an administrator must have installed Python for all users and enabled PATH entries. A non-administrative user can trigger a repair that incorrectly adds user-writable paths into PATH, enabling search-path hijacking of other users and system services. This affects Python (CPython) through 3.7.12, 3.8.x through 3.8.12, 3.9.x through 3.9.10, and 3.10.x through 3.10.2.",
							References: []db.Reference{
								{
									URL: "https://nvd.nist.gov/vuln/detail/CVE-2022-26488",
								},
								{
									URL:  "https://mail.python.org/archives/list/security-announce@python.org/thread/657Z4XULWZNIY5FRP3OWXHYKUSIH6DMN/",
									Tags: []string{"patch", "vendor-advisory"},
								},
								{
									URL:  "https://security.netapp.com/advisory/ntap-20220419-0005/",
									Tags: []string{"third-party-advisory"},
								},
							},
							Severities: []db.Severity{
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H",
										Version: "3.1",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "AV:L/AC:M/Au:N/C:P/I:P/A:P",
										Version: "2.0",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
							},
						},
					},
					Related: relatedEntries(
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2022-26488"},
								Ranges: []db.Range{
									{
										// match all versions
										Version: db.Version{
											Constraint: "",
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:           "a",
								Vendor:         "netapp",
								Product:        "active_iq_unified_manager",
								TargetSoftware: "windows",
							},
						},
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2022-26488"},
								Ranges: []db.Range{
									{
										// match all versions
										Version: db.Version{
											Constraint: "",
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "netapp",
								Product: "ontap_select_deploy_administration_utility",
							},
						},
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2022-26488"},
								Qualifiers: &db.PackageQualifiers{
									PlatformCPEs: []string{"cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}, // important!
								},
								Ranges: []db.Range{
									{Version: db.Version{Constraint: "<= 3.7.12"}},
									{Version: db.Version{Constraint: ">= 3.10.0, <= 3.10.2"}},
									{Version: db.Version{Constraint: ">= 3.8.0, <= 3.8.12"}},
									{Version: db.Version{Constraint: ">= 3.9.0, <= 3.9.10"}},
									{Version: db.Version{Constraint: "= 3.11.0-alpha1"}},
									{Version: db.Version{Constraint: "= 3.11.0-alpha2"}},
									{Version: db.Version{Constraint: "= 3.11.0-alpha3"}},
									{Version: db.Version{Constraint: "= 3.11.0-alpha4"}},
									{Version: db.Version{Constraint: "= 3.11.0-alpha5"}},
									{Version: db.Version{Constraint: "= 3.11.0-alpha6"}},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "python",
								Product: "python",
							},
						},
						db.CWEHandle{
							CVE:    "CVE-2022-26488",
							CWE:    "CWE-426",
							Source: "nvd@nist.gov",
							Type:   "Primary",
						},
					),
				},
			},
		},
		{
			name:     "multiple platform CPEs for single package",
			fixture:  "testdata/cve-2022-0543.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2022-0543",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2023, 9, 29, 15, 55, 24, 533000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2022, 2, 18, 20, 15, 17, 583000000, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2022-0543",
							Assigners:   []string{"security@debian.org"},
							Description: "It was discovered, that redis, a persistent key-value database, due to a packaging issue, is prone to a (Debian-specific) Lua sandbox escape, which could result in remote code execution.",
							References: []db.Reference{
								{
									URL: "https://nvd.nist.gov/vuln/detail/CVE-2022-0543",
								},
								{
									URL:  "http://packetstormsecurity.com/files/166885/Redis-Lua-Sandbox-Escape.html",
									Tags: []string{"exploit", "third-party-advisory", "vdb-entry"},
								},
								{
									URL:  "https://bugs.debian.org/1005787",
									Tags: []string{"issue-tracking", "patch", "third-party-advisory"},
								},
								{
									URL:  "https://lists.debian.org/debian-security-announce/2022/msg00048.html",
									Tags: []string{"mailing-list", "third-party-advisory"},
								},
								{
									URL:  "https://security.netapp.com/advisory/ntap-20220331-0004/",
									Tags: []string{"third-party-advisory"},
								},
								{
									URL:  "https://www.debian.org/security/2022/dsa-5081",
									Tags: []string{"mailing-list", "third-party-advisory"},
								},
								{
									URL:  "https://www.ubercomp.com/posts/2022-01-20_redis_on_debian_rce",
									Tags: []string{"third-party-advisory"},
								},
							},
							Severities: []db.Severity{
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
										Version: "3.1",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "AV:N/AC:L/Au:N/C:C/I:C/A:C",
										Version: "2.0",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
							},
						},
					},
					Related: relatedEntries(
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2022-0543"},
								Qualifiers: &db.PackageQualifiers{
									PlatformCPEs: []string{
										"cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:lts:*:*:*",
										"cpe:2.3:o:canonical:ubuntu_linux:21.10:*:*:*:-:*:*:*",
										"cpe:2.3:o:debian:debian_linux:9.0:*:*:*:*:*:*:*",
										"cpe:2.3:o:debian:debian_linux:10.0:*:*:*:*:*:*:*",
										"cpe:2.3:o:debian:debian_linux:11.0:*:*:*:*:*:*:*",
									},
								},
								Ranges: []db.Range{
									{
										// match all versions
										Version: db.Version{Constraint: ""},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "redis",
								Product: "redis",
							},
						},
						db.CWEHandle{
							CVE:    "CVE-2022-0543",
							CWE:    "CWE-862",
							Source: "nvd@nist.gov",
							Type:   "Primary",
						},
					),
				},
			},
		},
		{
			name:     "multiple platform CPEs for single package + fix and OS match",
			fixture:  "testdata/cve-2020-10729.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2020-10729",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2021, 12, 10, 19, 57, 6, 357000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2021, 5, 27, 19, 15, 7, 880000000, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2020-10729",
							Assigners:   []string{"secalert@redhat.com"},
							Description: "A flaw was found in the use of insufficiently random values in Ansible. Two random password lookups of the same length generate the equal value as the template caching action for the same file since no re-evaluation happens. The highest threat from this vulnerability would be that all passwords are exposed at once for the file. This flaw affects Ansible Engine versions before 2.9.6.",
							References: []db.Reference{
								{
									URL: "https://nvd.nist.gov/vuln/detail/CVE-2020-10729",
								},
								{
									URL:  "https://bugzilla.redhat.com/show_bug.cgi?id=1831089",
									Tags: []string{"issue-tracking", "vendor-advisory"},
								},
								{
									URL:  "https://github.com/ansible/ansible/issues/34144",
									Tags: []string{"exploit", "issue-tracking", "third-party-advisory"},
								},
								{
									URL:  "https://www.debian.org/security/2021/dsa-4950",
									Tags: []string{"third-party-advisory"},
								},
							},
							Severities: []db.Severity{
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
										Version: "3.1",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "AV:L/AC:L/Au:N/C:P/I:N/A:N",
										Version: "2.0",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
							},
						},
					},
					Related: relatedEntries(
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2020-10729"},
								Qualifiers: &db.PackageQualifiers{
									PlatformCPEs: []string{
										"cpe:2.3:o:redhat:enterprise_linux:7.0:*:*:*:*:*:*:*",
										"cpe:2.3:o:redhat:enterprise_linux:8.0:*:*:*:*:*:*:*",
									},
								},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: "< 2.9.6",
										},
										Fix: &db.Fix{
											Version: "2.9.6",
											State:   db.FixedStatus,
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "redhat",
								Product: "ansible_engine",
							},
						},
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2020-10729"},
								// note: no qualifiers !
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: "= 10.0",
										},
										// note: no fix!
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "o",
								Vendor:  "debian",
								Product: "debian_linux",
							},
						},
						db.CWEHandle{
							CVE:    "CVE-2020-10729",
							CWE:    "CWE-330",
							Source: "nvd@nist.gov",
							Type:   "Primary",
						},
						db.CWEHandle{
							CVE:    "CVE-2020-10729",
							CWE:    "CWE-330",
							Source: "secalert@redhat.com",
							Type:   "Secondary",
						},
					),
				},
			},
		},
		{
			name:     "application type as platform CPE",
			fixture:  "testdata/multiple-platforms-with-application-cpe.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2023-38733",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2023, 8, 26, 2, 25, 42, 957000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2023, 8, 22, 22, 15, 8, 460000000, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2023-38733",
							Assigners:   []string{"psirt@us.ibm.com"},
							Description: "IBM Robotic Process Automation 21.0.0 through 21.0.7.1 and 23.0.0 through 23.0.1 server could allow an authenticated user to view sensitive information from installation logs.  IBM X-Force Id:  262293.",
							References: []db.Reference{
								{
									URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-38733",
								},
								{
									URL:  "https://exchange.xforce.ibmcloud.com/vulnerabilities/262293",
									Tags: []string{"vdb-entry", "vendor-advisory"},
								},
								{
									URL:  "https://www.ibm.com/support/pages/node/7028223",
									Tags: []string{"patch", "vendor-advisory"},
								},
							},
							Severities: []db.Severity{
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
										Version: "3.1",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
										Version: "3.1",
									},
									Source: "psirt@us.ibm.com",
									Rank:   2,
								},
							},
						},
					},
					Related: relatedEntries(
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2023-38733"},
								Qualifiers: &db.PackageQualifiers{
									PlatformCPEs: []string{
										"cpe:2.3:a:redhat:openshift:-:*:*:*:*:*:*:*",
										"cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*",
									},
								},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: ">= 21.0.0, <= 21.0.7.3",
										},
									},
									{
										Version: db.Version{
											Constraint: ">= 23.0.0, <= 23.0.3",
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "ibm",
								Product: "robotic_process_automation",
							},
						},
						db.CWEHandle{
							CVE:    "CVE-2023-38733",
							CWE:    "CWE-532",
							Source: "nvd@nist.gov",
							Type:   "Primary",
						},
						db.CWEHandle{
							CVE:    "CVE-2023-38733",
							CWE:    "CWE-532",
							Source: "psirt@us.ibm.com",
							Type:   "Secondary",
						},
					),
				},
			},
		},
		{
			name:     "can process entries when the platform CPE is first",
			fixture:  "testdata/CVE-2023-45283-platform-cpe-first.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2023-45283",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2023, 12, 14, 10, 15, 7, 947000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2023, 11, 9, 17, 15, 8, 757000000, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2023-45283",
							Assigners:   []string{"security@golang.org"},
							Description: "The filepath package does not recognize paths with a \\??\\ prefix as special. On Windows, a path beginning with \\??\\ is a Root Local Device path equivalent to a path beginning with \\\\?\\. Paths with a \\??\\ prefix may be used to access arbitrary locations on the system. For example, the path \\??\\c:\\x is equivalent to the more common path c:\\x. Before fix, Clean could convert a rooted path such as \\a\\..\\??\\b into the root local device path \\??\\b. Clean will now convert this to .\\??\\b. Similarly, Join(\\, ??, b) could convert a seemingly innocent sequence of path elements into the root local device path \\??\\b. Join will now convert this to \\.\\??\\b. In addition, with fix, IsAbs now correctly reports paths beginning with \\??\\ as absolute, and VolumeName correctly reports the \\??\\ prefix as a volume name. UPDATE: Go 1.20.11 and Go 1.21.4 inadvertently changed the definition of the volume name in Windows paths starting with \\?, resulting in filepath.Clean(\\?\\c:) returning \\?\\c: rather than \\?\\c:\\ (among other effects). The previous behavior has been restored.",
							References: []db.Reference{
								{
									URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-45283",
								},
								{
									URL:  "http://www.openwall.com/lists/oss-security/2023/12/05/2",
									Tags: nil,
								},
								{
									URL:  "https://go.dev/cl/540277",
									Tags: []string{"issue-tracking", "vendor-advisory"},
								},
								{
									URL:  "https://go.dev/cl/541175",
									Tags: nil,
								},
								{
									URL:  "https://go.dev/issue/63713",
									Tags: []string{"issue-tracking", "vendor-advisory"},
								},
								{
									URL:  "https://go.dev/issue/64028",
									Tags: nil,
								},
								{
									URL:  "https://groups.google.com/g/golang-announce/c/4tU8LZfBFkY",
									Tags: []string{"issue-tracking", "mailing-list", "vendor-advisory"},
								},
								{
									URL:  "https://groups.google.com/g/golang-dev/c/6ypN5EjibjM/m/KmLVYH_uAgAJ",
									Tags: nil,
								},
								{
									URL:  "https://pkg.go.dev/vuln/GO-2023-2185",
									Tags: []string{"issue-tracking", "vendor-advisory"},
								},
								{
									URL:  "https://security.netapp.com/advisory/ntap-20231214-0008/",
									Tags: nil,
								},
							},
							Severities: []db.Severity{
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
										Version: "3.1",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
							},
						},
					},
					Related: relatedEntries(
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2023-45283"},
								Qualifiers: &db.PackageQualifiers{
									PlatformCPEs: []string{"cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"},
								},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: "< 1.20.11",
										},
										Fix: &db.Fix{
											Version: "1.20.11",
											State:   db.FixedStatus,
										},
									},
									{
										Version: db.Version{
											Constraint: ">= 1.21.0-0, < 1.21.4",
										},
										Fix: &db.Fix{
											Version: "1.21.4",
											State:   db.FixedStatus,
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "golang",
								Product: "go",
							},
						},
						db.CWEHandle{
							CVE:    "CVE-2023-45283",
							CWE:    "CWE-22",
							Source: "nvd@nist.gov",
							Type:   "Primary",
						},
					),
				},
			},
		},
		{
			name:     "can process entries when the platform CPE is last",
			fixture:  "testdata/CVE-2023-45283-platform-cpe-last.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2023-45283",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2023, 12, 14, 10, 15, 7, 947000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2023, 11, 9, 17, 15, 8, 757000000, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2023-45283",
							Assigners:   []string{"security@golang.org"},
							Description: "The filepath package does not recognize paths with a \\??\\ prefix as special. On Windows, a path beginning with \\??\\ is a Root Local Device path equivalent to a path beginning with \\\\?\\. Paths with a \\??\\ prefix may be used to access arbitrary locations on the system. For example, the path \\??\\c:\\x is equivalent to the more common path c:\\x. Before fix, Clean could convert a rooted path such as \\a\\..\\??\\b into the root local device path \\??\\b. Clean will now convert this to .\\??\\b. Similarly, Join(\\, ??, b) could convert a seemingly innocent sequence of path elements into the root local device path \\??\\b. Join will now convert this to \\.\\??\\b. In addition, with fix, IsAbs now correctly reports paths beginning with \\??\\ as absolute, and VolumeName correctly reports the \\??\\ prefix as a volume name. UPDATE: Go 1.20.11 and Go 1.21.4 inadvertently changed the definition of the volume name in Windows paths starting with \\?, resulting in filepath.Clean(\\?\\c:) returning \\?\\c: rather than \\?\\c:\\ (among other effects). The previous behavior has been restored.",
							References: []db.Reference{
								{
									URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-45283",
								},
								{
									URL:  "http://www.openwall.com/lists/oss-security/2023/12/05/2",
									Tags: nil,
								},
								{
									URL:  "https://go.dev/cl/540277",
									Tags: []string{"issue-tracking", "vendor-advisory"},
								},
								{
									URL:  "https://go.dev/cl/541175",
									Tags: nil,
								},
								{
									URL:  "https://go.dev/issue/63713",
									Tags: []string{"issue-tracking", "vendor-advisory"},
								},
								{
									URL:  "https://go.dev/issue/64028",
									Tags: nil,
								},
								{
									URL:  "https://groups.google.com/g/golang-announce/c/4tU8LZfBFkY",
									Tags: []string{"issue-tracking", "mailing-list", "vendor-advisory"},
								},
								{
									URL:  "https://groups.google.com/g/golang-dev/c/6ypN5EjibjM/m/KmLVYH_uAgAJ",
									Tags: nil,
								},
								{
									URL:  "https://pkg.go.dev/vuln/GO-2023-2185",
									Tags: []string{"issue-tracking", "vendor-advisory"},
								},
								{
									URL:  "https://security.netapp.com/advisory/ntap-20231214-0008/",
									Tags: nil,
								},
							},
							Severities: []db.Severity{
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
										Version: "3.1",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
							},
						},
					},
					Related: relatedEntries(
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2023-45283"},
								Qualifiers: &db.PackageQualifiers{
									PlatformCPEs: []string{"cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"},
								},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: "< 1.20.11",
										},
										Fix: &db.Fix{
											Version: "1.20.11",
											State:   db.FixedStatus,
										},
									},
									{
										Version: db.Version{
											Constraint: ">= 1.21.0-0, < 1.21.4",
										},
										Fix: &db.Fix{
											Version: "1.21.4",
											State:   db.FixedStatus,
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "golang",
								Product: "go",
							},
						},
						db.CWEHandle{
							CVE:    "CVE-2023-45283",
							CWE:    "CWE-22",
							Source: "nvd@nist.gov",
							Type:   "Primary",
						},
					),
				},
			},
		},
		{
			name: "a simple list of OS matches",
			// note: this was modified relative to the upstream data to account for additional interesting cases
			fixture:  "testdata/cve-2024-26663-standalone-os.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2024-26663",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2025, 1, 7, 17, 20, 30, 367000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2024, 4, 2, 7, 15, 43, 287000000, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2024-26663",
							Assigners:   []string{"416baaa9-dc9f-4396-8d5f-8c081fb06d67"},
							Description: "the description...",
							References: []db.Reference{
								{URL: "https://nvd.nist.gov/vuln/detail/CVE-2024-26663"},
								{
									URL:  "https://git.kernel.org/stable/c/0cd331dfd6023640c9669d0592bc0fd491205f87",
									Tags: []string{"patch"},
								},
							},
							Severities: []db.Severity{
								{
									Scheme: "CVSS",
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H",
										Version: "3.1",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
							},
						},
					},
					Related: relatedEntries(
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2024-26663"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: "= 10.0",
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "o",
								Vendor:  "debian",
								Product: "debian_linux",
							},
						},
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2024-26663"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: ">= 4.9, < 4.19.307",
										},
										Fix: &db.Fix{
											State:   db.FixedStatus,
											Version: "4.19.307",
										},
									},
									{
										Version: db.Version{
											Constraint: ">= 6.7, < 6.7.5",
										},
										Fix: &db.Fix{
											State:   db.FixedStatus,
											Version: "6.7.5",
										},
									},
									{
										Version: db.Version{
											Constraint: "= 6.8-rc1",
										},
									},
									{
										Version: db.Version{
											Constraint: "= 6.8-rc2",
										},
									},
									{
										Version: db.Version{
											Constraint: "= 6.8-rc3",
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "o",
								Vendor:  "linux",
								Product: "linux_kernel",
							},
						},
						db.CWEHandle{
							CVE:    "CVE-2024-26663",
							CWE:    "CWE-476",
							Source: "nvd@nist.gov",
							Type:   "Primary",
						},
					),
				},
			},
		},
		{
			name:     "drops nodes with unsupported topology",
			fixture:  "testdata/cve-2021-1566.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2021-1566",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2024, 11, 21, 5, 44, 38, 237000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2021, 6, 16, 18, 15, 8, 710000000, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2021-1566",
							Assigners:   []string{"psirt@cisco.com"},
							Description: "description.",
							References: []db.Reference{
								{URL: "https://nvd.nist.gov/vuln/detail/CVE-2021-1566"},
								{
									URL:  "https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-esa-wsa-cert-vali-n8L97RW",
									Tags: []string{"vendor-advisory"},
								},
							},
							Severities: []db.Severity{
								{
									Scheme: "CVSS",
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
										Version: "3.1",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
								{
									Scheme: "CVSS",
									Value: db.CVSSSeverity{
										Vector:  "AV:N/AC:M/Au:N/C:P/I:P/A:N",
										Version: "2.0",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
								{
									Scheme: "CVSS",
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
										Version: "3.1",
									},
									Source: "psirt@cisco.com",
									Rank:   2,
								},
							},
						},
					},
					Related: relatedEntries(
						db.CWEHandle{
							CVE:    "CVE-2021-1566",
							CWE:    "CWE-296",
							Source: "psirt@cisco.com",
							Type:   "Secondary",
						},
						db.CWEHandle{
							CVE:    "CVE-2021-1566",
							CWE:    "CWE-295",
							Source: "nvd@nist.gov",
							Type:   "Primary",
						},
					), // important! we dropped all of the node criteria since the topology is unsupported
				},
			},
		},
		{
			name:     "considers non-standard CPE fields",
			fixture:  "testdata/CVE-2008-3442.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2008-3442",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2008, 9, 5, 21, 43, 5, 500000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2008, 8, 1, 14, 41, 0, 0, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2008-3442",
							Assigners:   []string{"cve@mitre.org"},
							Description: "desc.",
							References:  []db.Reference{{URL: "https://nvd.nist.gov/vuln/detail/CVE-2008-3442"}},
						},
					},
					Related: relatedEntries(
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2008-3442"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: "= 10.0",
										},
									},
									{
										Version: db.Version{
											Constraint: "= 7.0",
										},
									},
									{
										Version: db.Version{
											Constraint: "= 8.0",
										},
									},
									{
										Version: db.Version{
											Constraint: "= 8.1",
										},
									},
									{
										Version: db.Version{
											Constraint: "= 9.0",
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "winzip",
								Product: "winzip",
							},
						},
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2008-3442"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: "= 8.1",
										},
									},
									{
										Version: db.Version{
											Constraint: "= 9.0",
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "winzip",
								Product: "winzip",
								Edition: "sr1",
							},
						},
						db.CWEHandle{
							CVE:    "CVE-2008-3442",
							CWE:    "CWE-94",
							Source: "nvd@nist.gov",
							Type:   "Primary",
						},
					),
				},
			},
		},
		{
			name:     "https://github.com/anchore/grype/issues/2807#issuecomment-3101447594",
			fixture:  "testdata/CVE-2004-0377.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2004-0377",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2025, 4, 3, 1, 3, 51, 193000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2004, 5, 4, 4, 0, 0, 0, time.UTC)),
						Status:        db.UnknownVulnerabilityStatus,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2004-0377",
							Assigners:   []string{"cve@mitre.org"},
							Description: "Buffer overflow in the win32_stat function for (1) ActiveState's ActivePerl and (2) Larry Wall's Perl before 5.8.3 allows local or remote attackers to execute arbitrary commands via filenames that end in a backslash character.",
							References: []db.Reference{
								{
									URL: "https://nvd.nist.gov/vuln/detail/CVE-2004-0377",
								},
							},
						},
					},
					Related: relatedEntries(
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs:   []string{"CVE-2004-0377"},
								Ranges: nil,
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "activestate",
								Product: "activeperl",
							},
						},
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2004-0377"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: "<= 5.8.3",
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "larry_wall",
								Product: "perl",
							},
						},
						db.CWEHandle{
							CVE:    "CVE-2004-0377",
							CWE:    "NVD-CWE-Other",
							Source: "nvd@nist.gov",
							Type:   "Primary",
						},
					),
				},
			},
		},
		{
			name:     "JVM packages version format detection",
			fixture:  "testdata/jvm-packages.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2023-JVM-TEST",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2024, 1, 23, 16, 32, 52, 103000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2024, 1, 17, 0, 15, 51, 677000000, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2023-JVM-TEST",
							Assigners:   []string{"cve@mitre.org"},
							Description: "Test vulnerability affecting JVM packages to demonstrate version format detection.",
							References: []db.Reference{
								{
									URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-JVM-TEST",
								},
								{
									URL:  "https://www.oracle.com/security-alerts/cpujan2024.html",
									Tags: []string{"patch", "vendor-advisory"},
								},
							},
							Severities: []db.Severity{
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
										Version: "3.1",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
							},
						},
					},
					Related: relatedEntries(
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2023-JVM-TEST"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Type:       "jvm",
											Constraint: "= 17.0.10",
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "adoptium",
								Product: "java",
							},
						},
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2023-JVM-TEST"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Type:       "jvm",
											Constraint: "= 21.0.2",
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "azul",
								Product: "zulu",
							},
						},
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2023-JVM-TEST"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Type:       "jvm",
											Constraint: "= 17.0.10",
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "eclipse",
								Product: "openjdk",
							},
						},
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2023-JVM-TEST"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Type:       "jvm",
											Constraint: "= 11.0.22",
										},
									},
									{
										Version: db.Version{
											Type:       "jvm",
											Constraint: "= 8u401",
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "oracle",
								Product: "jdk",
							},
						},
						db.CWEHandle{
							CVE:    "CVE-2023-JVM-TEST",
							CWE:    "CWE-79",
							Source: "nvd@nist.gov",
							Type:   "Primary",
						},
					),
				},
			},
		},
		{
			name:     "Affected package handles and affected CPE handles",
			fixture:  "testdata/CVE-2026-25076-affected-package-handles.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2026-25076",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2026, 3, 16, 14, 54, 11, 293000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2026, 3, 13, 19, 54, 18, 827000000, time.UTC)),
						Status:        db.VulnerabilityAnalyzing,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2026-25076",
							Assigners:   []string{"disclosure@vulncheck.com"},
							Description: "Anchore Enterprise versions before 5.25.1 contain an SQL injection vulnerability in the GraphQL Reports API. An authenticated attacker that is able to access the GraphQL API could execute arbitrary SQL instructions resulting in modifications to the data contained in the Anchore Enterprise database.",
							References: []db.Reference{
								{
									URL: "https://nvd.nist.gov/vuln/detail/CVE-2026-25076",
								},
								{
									URL: "https://anchore.com/platform/",
								},
								{
									URL: "https://docs.anchore.com/current/docs/release_notes/enterprise/5251/",
								},
								{
									URL: "https://www.vulncheck.com/advisories/anchore-enterprise-graphql-reports-api-sql-injection",
								},
							},
							Severities: []db.Severity{
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
										Version: "3.1",
									},
									Source: "disclosure@vulncheck.com",
									Rank:   1,
								},
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
										Version: "4.0",
									},
									Source: "disclosure@vulncheck.com",
									Rank:   2,
								},
							},
						},
					},
					Related: relatedEntries(
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2026-25076"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Type:       "python",
											Constraint: "< 5.25.1",
										},
										Fix: &db.Fix{
											Version: "5.25.1",
											State:   db.FixedStatus,
											Detail: &v6.FixDetail{
												Available: &v6.FixAvailability{
													Date: timeRef(time.Date(2026, 3, 21, 0, 0, 0, 0, time.UTC)),
													Kind: "first-observed",
												},
											},
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:            "a",
								Vendor:          "anchore",
								Product:         "anchore",
								SoftwareEdition: "enterprise",
								TargetSoftware:  "python",
							},
						},
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2026-25076"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Type:       "python",
											Constraint: "< 5.25.1",
										},
										Fix: &db.Fix{
											Version: "5.25.1",
											State:   db.FixedStatus,
											Detail: &v6.FixDetail{
												Available: &v6.FixAvailability{
													Date: timeRef(time.Date(2026, 3, 21, 0, 0, 0, 0, time.UTC)),
													Kind: "first-observed",
												},
											},
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:           "a",
								Vendor:         "anchore",
								Product:        "anchore_enterprise",
								TargetSoftware: "python",
							},
						},
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2026-25076"},
							},
							CPE: &db.Cpe{
								Part:           "a",
								Vendor:         "anchore",
								Product:        "engine",
								TargetSoftware: "python",
							},
						},
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2026-25076"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Type:       "python",
											Constraint: "< 5.25.1",
										},
										Fix: &db.Fix{
											Version: "5.25.1",
											State:   db.FixedStatus,
											Detail: &v6.FixDetail{
												Available: &v6.FixAvailability{
													Date: timeRef(time.Date(2026, 3, 26, 0, 0, 0, 0, time.UTC)),
													Kind: "first-observed",
												},
											},
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:           "a",
								Vendor:         "anchore",
								Product:        "enterprise",
								TargetSoftware: "python",
							},
						},
						db.AffectedPackageHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2026-25076"},
							},
							Package: &db.Package{
								Ecosystem: "python",
								Name:      "anchore-engine",
								CPEs: []db.Cpe{
									{
										Part:           "a",
										Vendor:         "anchore",
										Product:        "engine",
										TargetSoftware: "python",
									},
								},
							},
						},
						db.AffectedPackageHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2026-25076"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Type:       "python",
											Constraint: "< 5.25.1",
										},
										Fix: &db.Fix{
											Version: "5.25.1",
											State:   db.FixedStatus,
											Detail: &v6.FixDetail{
												Available: &v6.FixAvailability{
													Date: timeRef(time.Date(2026, 3, 21, 0, 0, 0, 0, time.UTC)),
													Kind: "first-observed",
												},
											},
										},
									},
								},
							},
							Package: &db.Package{
								Ecosystem: "python",
								Name:      "anchore-enterprise",
								CPEs: []db.Cpe{
									{
										Part:            "a",
										Vendor:          "anchore",
										Product:         "anchore",
										SoftwareEdition: "enterprise",
										TargetSoftware:  "python",
									},
								},
							},
						},
						db.AffectedPackageHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2026-25076"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Type:       "python",
											Constraint: "< 5.25.1",
										},
										Fix: &db.Fix{
											Version: "5.25.1",
											State:   db.FixedStatus,
											Detail: &v6.FixDetail{
												Available: &v6.FixAvailability{
													Date: timeRef(time.Date(2026, 3, 21, 0, 0, 0, 0, time.UTC)),
													Kind: "first-observed",
												},
											},
										},
									},
								},
							},
							Package: &db.Package{
								Ecosystem: "python",
								Name:      "anchore-enterprise",
								CPEs: []db.Cpe{
									{
										Part:           "a",
										Vendor:         "anchore",
										Product:        "anchore_enterprise",
										TargetSoftware: "python",
									},
								},
							},
						},
						db.AffectedPackageHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2026-25076"},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Type:       "python",
											Constraint: "< 5.25.1",
										},
										Fix: &db.Fix{
											Version: "5.25.1",
											State:   db.FixedStatus,
											Detail: &v6.FixDetail{
												Available: &v6.FixAvailability{
													Date: timeRef(time.Date(2026, 3, 26, 0, 0, 0, 0, time.UTC)),
													Kind: "first-observed",
												},
											},
										},
									},
								},
							},
							Package: &db.Package{
								Ecosystem: "python",
								Name:      "anchore-enterprise",
								CPEs: []db.Cpe{
									{
										Part:           "a",
										Vendor:         "anchore",
										Product:        "enterprise",
										TargetSoftware: "python",
									},
								},
							},
						},
						db.CWEHandle{
							CVE:    "CVE-2026-25076",
							CWE:    "CWE-89",
							Source: "disclosure@vulncheck.com",
							Type:   "Primary",
						},
					),
				},
			},
		},
		{
			name:     "Determine platform CPEs from node with both affected and unaffected product ranges",
			fixture:  "testdata/product-affected-and-unaffected-range-with-platforms.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2025-30331111111",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2026, 4, 13, 15, 16, 57, 157000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2025, 4, 1, 13, 15, 41, 697000000, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2025-30331111111",
							Assigners:   []string{"security@mozilla.org"},
							Description: "",
							References: []db.Reference{
								{
									URL: "https://nvd.nist.gov/vuln/detail/CVE-2025-30331111111",
								},
							},
						},
					},
					Related: relatedEntries(
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2025-30331111111"},
								Qualifiers: &db.PackageQualifiers{
									PlatformCPEs: []string{"cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"},
								},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: "< 137",
										},
										Fix: &db.Fix{
											Version: "137",
											State:   db.FixedStatus,
											Detail: &v6.FixDetail{
												Available: &v6.FixAvailability{
													Date: timeRef(time.Date(2025, 9, 4, 0, 0, 0, 0, time.UTC)),
													Kind: "first-observed",
												},
											},
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "mozilla",
								Product: "firefox",
							},
						},
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2025-30331111111"},
								Qualifiers: &db.PackageQualifiers{
									PlatformCPEs: []string{"cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"},
								},
								Ranges: []db.Range{
									{
										Version: db.Version{
											Constraint: "< 137",
										},
										Fix: &db.Fix{
											Version: "137",
											State:   db.FixedStatus,
											Detail: &v6.FixDetail{
												Available: &v6.FixAvailability{
													Date: timeRef(time.Date(2025, 9, 4, 0, 0, 0, 0, time.UTC)),
													Kind: "first-observed",
												},
											},
										},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "mozilla",
								Product: "firefox_esr",
							},
						},
					),
				},
			},
		},
		{
			// real CVE-2024-3400 data (NVD API, cpeMatch list trimmed the same way
			// CVE-2023-45283's fixtures are), with a real single-source metrics.ssvcV203
			// block from CISA.
			name:     "single ssvcV203 entry produces one SsvcHandle",
			fixture:  "testdata/CVE-2024-3400-ssvc.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2024-3400",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2026, 6, 17, 7, 44, 11, 533000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2024, 4, 12, 8, 15, 6, 230000000, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2024-3400",
							Assigners:   []string{"psirt@paloaltonetworks.com"},
							Description: "A command injection as a result of arbitrary file creation vulnerability in the GlobalProtect feature of Palo Alto Networks PAN-OS software for specific PAN-OS versions and distinct feature configurations may enable an unauthenticated attacker to execute arbitrary code with root privileges on the firewall.\n\nCloud NGFW, Panorama appliances, and Prisma Access are not impacted by this vulnerability.",
							References: []db.Reference{
								{
									URL: "https://nvd.nist.gov/vuln/detail/CVE-2024-3400",
								},
								{
									URL:  "https://security.paloaltonetworks.com/CVE-2024-3400",
									Tags: []string{"vendor-advisory"},
								},
								{
									URL:  "https://unit42.paloaltonetworks.com/cve-2024-3400/",
									Tags: []string{"exploit", "vendor-advisory"},
								},
								{
									URL:  "https://www.paloaltonetworks.com/blog/2024/04/more-on-the-pan-os-cve/",
									Tags: []string{"technical-description", "vendor-advisory"},
								},
								{
									URL:  "https://www.volexity.com/blog/2024/04/12/zero-day-exploitation-of-unauthenticated-remote-code-execution-vulnerability-in-globalprotect-cve-2024-3400/",
									Tags: []string{"exploit", "third-party-advisory"},
								},
								{
									URL:  "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2024-3400",
									Tags: []string{"us-government-resource"},
								},
							},
							Severities: []db.Severity{
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
										Version: "3.1",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
										Version: "3.1",
									},
									Source: "psirt@paloaltonetworks.com",
									Rank:   2,
								},
							},
						},
					},
					Related: relatedEntries(
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2024-3400"},
								Ranges: []db.Range{
									{Version: db.Version{Constraint: "= 10.2.0"}},
									{Version: db.Version{Constraint: "= 10.2.0-h1"}},
								},
							},
							CPE: &db.Cpe{
								Part:    "o",
								Vendor:  "paloaltonetworks",
								Product: "pan-os",
							},
						},
						db.CWEHandle{
							CVE:    "CVE-2024-3400",
							CWE:    "CWE-20",
							Source: "psirt@paloaltonetworks.com",
							Type:   "Secondary",
						},
						db.CWEHandle{
							CVE:    "CVE-2024-3400",
							CWE:    "CWE-77",
							Source: "psirt@paloaltonetworks.com",
							Type:   "Secondary",
						},
						db.CWEHandle{
							CVE:    "CVE-2024-3400",
							CWE:    "CWE-77",
							Source: "nvd@nist.gov",
							Type:   "Primary",
						},
						db.SsvcHandle{
							Cve:             "CVE-2024-3400",
							Source:          "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							Role:            "CISA Coordinator",
							Version:         "2.0.3",
							Timestamp:       timeRef(time.Date(2024, 4, 17, 4, 0, 13, 543064000, time.UTC)),
							Exploitation:    "active",
							Automatable:     "yes",
							TechnicalImpact: "total",
						},
					),
				},
			},
		},
		{
			// real CVE-2025-3928 data (NVD API), verbatim apart from the configurations block,
			// which is trimmed to its single vulnerable OR node the way the CVE-2023-45283
			// fixtures trim theirs. CISA publishes SSVC assessments under two source UUIDs, so
			// more than one ssvcV203 entry is a shape NVD really emits; NVD is also observed
			// repeating the same source with a later timestamp (CVE-2023-43000) and repeating
			// byte-identical entries (CVE-2025-31277), which is why nothing here dedupes.
			name:     "multiple ssvcV203 sources each produce a SsvcHandle",
			fixture:  "testdata/CVE-2025-3928-ssvc-multi-source.json",
			provider: "nvd",
			config:   defaultConfig(),
			want: []transformers.RelatedEntries{
				{
					VulnerabilityHandle: &db.VulnerabilityHandle{
						Name:          "CVE-2025-3928",
						ProviderID:    "nvd",
						Provider:      expectedProvider("nvd"),
						ModifiedDate:  timeRef(time.Date(2026, 6, 17, 9, 20, 56, 593000000, time.UTC)),
						PublishedDate: timeRef(time.Date(2025, 4, 25, 16, 15, 27, 817000000, time.UTC)),
						Status:        db.VulnerabilityActive,
						BlobValue: &db.VulnerabilityBlob{
							ID:          "CVE-2025-3928",
							Assigners:   []string{"9119a7d8-5eab-497f-8521-727c672e3725"},
							Description: "Commvault Web Server has an unspecified vulnerability that can be exploited by a remote, authenticated attacker. According to the Commvault advisory: \"Webservers can be compromised through bad actors creating and executing webshells.\" Fixed in version 11.36.46, 11.32.89, 11.28.141, and 11.20.217 for Windows and Linux platforms. This vulnerability was added to the CISA Known Exploited Vulnerabilities (KEV) Catalog on 2025-04-28.",
							References: []db.Reference{
								{
									URL: "https://nvd.nist.gov/vuln/detail/CVE-2025-3928",
								},
								{
									URL:  "https://documentation.commvault.com/securityadvisories/CV_2025_03_1.html",
									Tags: []string{"vendor-advisory"},
								},
								{
									URL:  "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2025-3928",
									Tags: []string{"third-party-advisory", "us-government-resource"},
								},
								{
									URL:  "https://www.cisa.gov/news-events/alerts/2025/05/22/advisory-update-cyber-threat-activity-targeting-commvaults-saas-cloud-application-metallic",
									Tags: []string{"third-party-advisory", "us-government-resource"},
								},
								{
									URL:  "https://www.commvault.com/blogs/customer-security-update",
									Tags: []string{"vendor-advisory"},
								},
								{
									URL:  "https://www.commvault.com/blogs/notice-security-advisory-update",
									Tags: []string{"vendor-advisory"},
								},
								{
									URL:  "https://www.commvault.com/blogs/security-advisory-march-7-2025",
									Tags: []string{"vendor-advisory"},
								},
								{
									URL:  "https://www.bleepingcomputer.com/news/security/commvault-says-recent-breach-didnt-impact-customer-backup-data/",
									Tags: []string{"third-party-advisory"},
								},
								{
									URL:  "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2025-3928",
									Tags: []string{"us-government-resource"},
								},
							},
							Severities: []db.Severity{
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
										Version: "3.1",
									},
									Source: "nvd@nist.gov",
									Rank:   1,
								},
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
										Version: "4.0",
									},
									Source: "9119a7d8-5eab-497f-8521-727c672e3725",
									Rank:   2,
								},
								{
									Scheme: db.SeveritySchemeCVSS,
									Value: db.CVSSSeverity{
										Vector:  "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
										Version: "3.1",
									},
									Source: "9119a7d8-5eab-497f-8521-727c672e3725",
									Rank:   2,
								},
							},
						},
					},
					Related: relatedEntries(
						db.AffectedCPEHandle{
							BlobValue: &db.PackageBlob{
								CVEs: []string{"CVE-2025-3928"},
								Ranges: []db.Range{
									{
										Version: db.Version{Constraint: ">= 11.20.0, < 11.20.217"},
										Fix:     &db.Fix{Version: "11.20.217", State: db.FixedStatus},
									},
									{
										Version: db.Version{Constraint: ">= 11.28.0, < 11.28.141"},
										Fix:     &db.Fix{Version: "11.28.141", State: db.FixedStatus},
									},
									{
										Version: db.Version{Constraint: ">= 11.32.0, < 11.32.89"},
										Fix:     &db.Fix{Version: "11.32.89", State: db.FixedStatus},
									},
									{
										Version: db.Version{Constraint: ">= 11.36.0, < 11.36.46"},
										Fix:     &db.Fix{Version: "11.36.46", State: db.FixedStatus},
									},
								},
							},
							CPE: &db.Cpe{
								Part:    "a",
								Vendor:  "commvault",
								Product: "commvault",
							},
						},
						db.SsvcHandle{
							Cve:             "CVE-2025-3928",
							Source:          "9119a7d8-5eab-497f-8521-727c672e3725",
							Role:            "CISA Coordinator",
							Version:         "2.0.3",
							Timestamp:       timeRef(time.Date(2025, 4, 25, 17, 58, 52, 842478000, time.UTC)),
							Exploitation:    "none",
							Automatable:     "no",
							TechnicalImpact: "total",
						},
						db.SsvcHandle{
							Cve:             "CVE-2025-3928",
							Source:          "134c704f-9b21-4f2e-91b3-4a467353bcc0",
							Role:            "CISA Coordinator",
							Version:         "2.0.3",
							Timestamp:       timeRef(time.Date(2025, 4, 30, 3, 56, 24, 936967000, time.UTC)),
							Exploitation:    "active",
							Automatable:     "no",
							TechnicalImpact: "total",
						},
					),
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			vulns := loadFixture(t, test.fixture)

			var actual []transformers.RelatedEntries
			for _, vuln := range vulns {
				if test.config == (Config{}) {
					test.config = defaultConfig()
				}
				entries, err := Transformer(test.config)(vuln, inputProviderState(test.provider))
				require.NoError(t, err)
				for _, entry := range entries {
					e, ok := entry.Data.(transformers.RelatedEntries)
					require.True(t, ok)
					actual = append(actual, e)
				}
			}

			if diff := cmp.Diff(test.want, actual); diff != "" {
				t.Errorf("data entries mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func relatedEntries(items ...any) []any {
	return items
}

func loadFixture(t *testing.T, fixturePath string) []unmarshal.NVDVulnerability {
	t.Helper()

	f, err := os.Open(fixturePath)
	require.NoError(t, err)
	defer func() {
		require.NoError(t, f.Close())
	}()

	entries, err := unmarshal.NvdVulnerabilityEntries(f)
	require.NoError(t, err)

	var vulns []unmarshal.NVDVulnerability
	for _, entry := range entries {
		vulns = append(vulns, entry.Cve)
	}

	return vulns
}

func timeRef(ti time.Time) *time.Time {
	return &ti
}

func TestGetSSVC(t *testing.T) {
	ssvc := func(opts ...nvd.SsvcOptionV203) unmarshal.NVDVulnerability {
		return unmarshal.NVDVulnerability{
			ID: "CVE-2025-3928",
			Metrics: &nvd.Metrics{
				SsvcV203: []nvd.SsvcV203{
					{
						Source: "134c704f-9b21-4f2e-91b3-4a467353bcc0",
						SsvcData: nvd.SsvcDataV203{
							Role:    "CISA Coordinator",
							Version: "2.0.3",
							Options: opts,
						},
					},
				},
			},
		}
	}

	tests := []struct {
		name string
		vuln unmarshal.NVDVulnerability
		want []db.SsvcHandle
	}{
		{
			name: "no metrics block at all",
			vuln: unmarshal.NVDVulnerability{ID: "CVE-2025-3928"},
			want: nil,
		},
		{
			name: "metrics block present but no ssvcV203",
			vuln: unmarshal.NVDVulnerability{
				ID:      "CVE-2025-3928",
				Metrics: &nvd.Metrics{CvssMetricV31: []nvd.CvssV31{{Source: "nvd@nist.gov"}}},
			},
			want: nil,
		},
		{
			name: "no timestamp stays nil rather than becoming year 1",
			vuln: ssvc(nvd.SsvcOptionV203{Exploitation: strRef("active")}),
			want: []db.SsvcHandle{
				{
					Cve:          "CVE-2025-3928",
					Source:       "134c704f-9b21-4f2e-91b3-4a467353bcc0",
					Role:         "CISA Coordinator",
					Version:      "2.0.3",
					Exploitation: "active",
				},
			},
		},
		{
			name: "unrecognized decision point does not break the rest of the assessment",
			vuln: ssvc(
				nvd.SsvcOptionV203{Exploitation: strRef("active")},
				nvd.SsvcOptionV203{Unrecognized: []string{"missionPrevalence"}},
				nvd.SsvcOptionV203{TechnicalImpact: strRef("total")},
			),
			want: []db.SsvcHandle{
				{
					Cve:             "CVE-2025-3928",
					Source:          "134c704f-9b21-4f2e-91b3-4a467353bcc0",
					Role:            "CISA Coordinator",
					Version:         "2.0.3",
					Exploitation:    "active",
					TechnicalImpact: "total",
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if d := cmp.Diff(tt.want, getSSVC(tt.vuln)); d != "" {
				t.Errorf("unexpected SSVC handles (-want +got):\n%s", d)
			}
		})
	}
}

func strRef(s string) *string {
	return &s
}

func TestIsValidCWE(t *testing.T) {
	tests := []struct {
		name     string
		cwe      string
		expected bool
	}{
		{
			name:     "empty string",
			cwe:      "",
			expected: false,
		},
		{
			name:     "NVD-CWE-noinfo",
			cwe:      "NVD-CWE-noinfo",
			expected: false,
		},
		{
			name:     "NVD-CWE-Other",
			cwe:      "NVD-CWE-Other",
			expected: true,
		},
		{
			name:     "valid CWE with single digit",
			cwe:      "CWE-1",
			expected: true,
		},
		{
			name:     "valid CWE with multiple digits",
			cwe:      "CWE-123",
			expected: true,
		},
		{
			name:     "valid CWE-79",
			cwe:      "CWE-79",
			expected: true,
		},
		{
			name:     "valid CWE-89",
			cwe:      "CWE-89",
			expected: true,
		},
		{
			name:     "invalid CWE without prefix",
			cwe:      "123",
			expected: false,
		},
		{
			name:     "invalid CWE without number",
			cwe:      "CWE-",
			expected: false,
		},
		{
			name:     "invalid CWE with letters",
			cwe:      "CWE-ABC",
			expected: false,
		},
		{
			name:     "invalid lowercase cwe",
			cwe:      "cwe-123",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isValidCWE(tt.cwe)
			if got != tt.expected {
				t.Errorf("isValidCWE(%q) = %v, want %v", tt.cwe, got, tt.expected)
			}
		})
	}
}

func TestGetReferences(t *testing.T) {
	tests := []struct {
		name     string
		vuln     unmarshal.NVDVulnerability
		expected []db.Reference
	}{
		{
			name: "no upstream references - only canonical NVD URL",
			vuln: unmarshal.NVDVulnerability{
				ID:         "CVE-2023-12345",
				References: []nvd.Reference{},
			},
			expected: []db.Reference{
				{URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-12345"},
			},
		},
		{
			name: "single unique reference",
			vuln: unmarshal.NVDVulnerability{
				ID: "CVE-2023-12345",
				References: []nvd.Reference{
					{URL: "https://example.com/advisory", Tags: []string{"patch", "vendor-advisory"}},
				},
			},
			expected: []db.Reference{
				{URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-12345"},
				{URL: "https://example.com/advisory", Tags: []string{"patch", "vendor-advisory"}},
			},
		},
		{
			name: "multiple unique references",
			vuln: unmarshal.NVDVulnerability{
				ID: "CVE-2023-12345",
				References: []nvd.Reference{
					{URL: "https://example.com/advisory", Tags: []string{"patch"}},
					{URL: "https://github.com/project/issues/123", Tags: []string{"issue-tracking"}},
				},
			},
			expected: []db.Reference{
				{URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-12345"},
				{URL: "https://example.com/advisory", Tags: []string{"patch"}},
				{URL: "https://github.com/project/issues/123", Tags: []string{"issue-tracking"}},
			},
		},
		{
			name: "exact duplicate references",
			vuln: unmarshal.NVDVulnerability{
				ID: "CVE-2023-12345",
				References: []nvd.Reference{
					{URL: "https://example.com", Tags: []string{"patch", "vendor-advisory"}},
					{URL: "https://example.com", Tags: []string{"patch", "vendor-advisory"}},
				},
			},
			expected: []db.Reference{
				{URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-12345"},
				{URL: "https://example.com", Tags: []string{"patch", "vendor-advisory"}},
			},
		},
		{
			name: "duplicate with tags in different order (congruent sets)",
			vuln: unmarshal.NVDVulnerability{
				ID: "CVE-2023-12345",
				References: []nvd.Reference{
					{URL: "https://example.com", Tags: []string{"patch", "vendor-advisory"}},
					{URL: "https://example.com", Tags: []string{"vendor-advisory", "patch"}},
				},
			},
			expected: []db.Reference{
				{URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-12345"},
				{URL: "https://example.com", Tags: []string{"patch", "vendor-advisory"}},
			},
		},
		{
			name: "same URL with different tags - keep both",
			vuln: unmarshal.NVDVulnerability{
				ID: "CVE-2023-12345",
				References: []nvd.Reference{
					{URL: "https://example.com", Tags: []string{"patch"}},
					{URL: "https://example.com", Tags: []string{"vendor-advisory"}},
				},
			},
			expected: []db.Reference{
				{URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-12345"},
				{URL: "https://example.com", Tags: []string{"patch"}},
				{URL: "https://example.com", Tags: []string{"vendor-advisory"}},
			},
		},
		{
			name: "same URL with and without tags - keep both",
			vuln: unmarshal.NVDVulnerability{
				ID: "CVE-2023-12345",
				References: []nvd.Reference{
					{URL: "https://example.com", Tags: []string{"patch"}},
					{URL: "https://example.com", Tags: nil},
				},
			},
			expected: []db.Reference{
				{URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-12345"},
				{URL: "https://example.com", Tags: []string{"patch"}},
				{URL: "https://example.com"},
			},
		},
		{
			name: "duplicate canonical NVD URL in upstream data",
			vuln: unmarshal.NVDVulnerability{
				ID: "CVE-2023-12345",
				References: []nvd.Reference{
					{URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-12345", Tags: nil},
					{URL: "https://example.com/advisory", Tags: []string{"vendor-advisory"}},
				},
			},
			expected: []db.Reference{
				{URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-12345"},
				{URL: "https://example.com/advisory", Tags: []string{"vendor-advisory"}},
			},
		},
		{
			name: "empty URL in upstream data - should be filtered",
			vuln: unmarshal.NVDVulnerability{
				ID: "CVE-2023-12345",
				References: []nvd.Reference{
					{URL: "", Tags: []string{"patch"}},
					{URL: "https://example.com", Tags: []string{"vendor-advisory"}},
				},
			},
			expected: []db.Reference{
				{URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-12345"},
				{URL: "https://example.com", Tags: []string{"vendor-advisory"}},
			},
		},
		{
			name: "multiple duplicates among many references",
			vuln: unmarshal.NVDVulnerability{
				ID: "CVE-2023-12345",
				References: []nvd.Reference{
					{URL: "https://example.com/1", Tags: []string{"patch"}},
					{URL: "https://example.com/2", Tags: []string{"vendor-advisory"}},
					{URL: "https://example.com/1", Tags: []string{"patch"}},
					{URL: "https://example.com/3", Tags: nil},
					{URL: "https://example.com/2", Tags: []string{"vendor-advisory"}},
					{URL: "https://example.com/3", Tags: []string{}},
				},
			},
			expected: []db.Reference{
				{URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-12345"},
				{URL: "https://example.com/1", Tags: []string{"patch"}},
				{URL: "https://example.com/2", Tags: []string{"vendor-advisory"}},
				{URL: "https://example.com/3"},
			},
		},
		{
			name: "preserves order of first occurrence",
			vuln: unmarshal.NVDVulnerability{
				ID: "CVE-2023-12345",
				References: []nvd.Reference{
					{URL: "https://example.com/1", Tags: []string{"patch"}},
					{URL: "https://example.com/2", Tags: []string{"advisory"}},
					{URL: "https://example.com/3", Tags: []string{"exploit"}},
					{URL: "https://example.com/1", Tags: []string{"patch"}},
				},
			},
			expected: []db.Reference{
				{URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-12345"},
				{URL: "https://example.com/1", Tags: []string{"patch"}},
				{URL: "https://example.com/2", Tags: []string{"advisory"}},
				{URL: "https://example.com/3", Tags: []string{"exploit"}},
			},
		},
		{
			name: "complex real-world scenario with duplicates and tag reordering",
			vuln: unmarshal.NVDVulnerability{
				ID: "CVE-2023-12345",
				References: []nvd.Reference{
					{URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-12345"},
					{URL: "https://github.com/project/issues/123", Tags: []string{"issue-tracking", "third-party-advisory"}},
					{URL: "https://security.vendor.com/advisory", Tags: []string{"patch", "vendor-advisory"}},
					{URL: "https://github.com/project/issues/123", Tags: []string{"third-party-advisory", "issue-tracking"}},
					{URL: "https://lists.vendor.com/announce", Tags: []string{"mailing-list"}},
				},
			},
			expected: []db.Reference{
				{URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-12345"},
				{URL: "https://github.com/project/issues/123", Tags: []string{"issue-tracking", "third-party-advisory"}},
				{URL: "https://security.vendor.com/advisory", Tags: []string{"patch", "vendor-advisory"}},
				{URL: "https://lists.vendor.com/announce", Tags: []string{"mailing-list"}},
			},
		},
		{
			name: "references with nil tags vs empty tags - treated as identical",
			vuln: unmarshal.NVDVulnerability{
				ID: "CVE-2023-12345",
				References: []nvd.Reference{
					{URL: "https://example.com", Tags: nil},
					{URL: "https://example.com", Tags: []string{}},
				},
			},
			expected: []db.Reference{
				{URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-12345"},
				{URL: "https://example.com"},
			},
		},
		{
			name: "duplicate after different tags on same URL - exposes logic bug",
			vuln: unmarshal.NVDVulnerability{
				ID: "CVE-2023-12345",
				References: []nvd.Reference{
					{URL: "https://example.com", Tags: []string{"patch"}},
					{URL: "https://example.com", Tags: []string{"vendor-advisory"}},
					{URL: "https://example.com", Tags: []string{"patch"}}, // duplicate of first
				},
			},
			expected: []db.Reference{
				{URL: "https://nvd.nist.gov/vuln/detail/CVE-2023-12345"},
				{URL: "https://example.com", Tags: []string{"patch"}},
				{URL: "https://example.com", Tags: []string{"vendor-advisory"}},
				// Should NOT have a duplicate "patch" entry here
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			actual := getReferences(tt.vuln)

			if diff := cmp.Diff(tt.expected, actual, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("getReferences() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestGetSSVC_deduplicatesIdenticalEntries(t *testing.T) {
	// NVD serves byte-identical repeats of an ssvcV203 entry on some records: CVE-2023-43000
	// carries the same assessment twice, with the same source and the same timestamp. A repeat
	// carries no information, and every row of it comes back from GetSsvcs.
	entry := func(timestamp, exploitation string) nvd.SsvcV203 {
		return nvd.SsvcV203{
			Source: "134c704f-9b21-4f2e-91b3-4a467353bcc0",
			SsvcData: nvd.SsvcDataV203{
				Timestamp: timestamp,
				Role:      "CISA Coordinator",
				Version:   "2.0.3",
				Options:   []nvd.SsvcOptionV203{{Exploitation: &exploitation}},
			},
		}
	}

	tests := []struct {
		name    string
		entries []nvd.SsvcV203
		want    int
	}{
		{
			name:    "an exact repeat collapses to one row",
			entries: []nvd.SsvcV203{entry("2026-03-06T05:01:14.932410Z", "active"), entry("2026-03-06T05:01:14.932410Z", "active")},
			want:    1,
		},
		{
			name:    "a later re-assessment from the same source is kept",
			entries: []nvd.SsvcV203{entry("2025-04-25T17:58:52.842478Z", "none"), entry("2025-04-30T03:56:24.936967Z", "active")},
			want:    2,
		},
		{
			name:    "the same timestamp with a different decision is kept",
			entries: []nvd.SsvcV203{entry("2026-03-06T05:01:14.932410Z", "none"), entry("2026-03-06T05:01:14.932410Z", "active")},
			want:    2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := getSSVC(unmarshal.NVDVulnerability{
				ID:      "CVE-2023-43000",
				Metrics: &nvd.Metrics{SsvcV203: tt.entries},
			})
			require.Len(t, got, tt.want)
		})
	}
}

// affectedRows renders the CPE and package rows of a transformed entry, which is what CNA data changes.
func affectedRows(t *testing.T, entries []data.Entry) (vuln *db.VulnerabilityHandle, cpes, pkgs []string) {
	t.Helper()
	require.Len(t, entries, 1)
	re, ok := entries[0].Data.(transformers.RelatedEntries)
	require.True(t, ok)
	for _, r := range re.Related {
		switch h := r.(type) {
		case db.AffectedCPEHandle:
			cpes = append(cpes, h.String())
		case db.AffectedPackageHandle:
			pkgs = append(pkgs, h.String())
		case transformers.CNAAffectedPackage:
			pkgs = append(pkgs, h.Handle.String())
		}
	}
	return re.VulnerabilityHandle, cpes, pkgs
}

func transformWithCNA(t *testing.T, nvdFixture string, cna ...string) (cpes, pkgs []string) {
	t.Helper()
	cfg := defaultConfig()
	if len(cna) > 0 {
		cfg.CNA = newTestIndex(t, cna...)
	}
	vulns := loadFixture(t, nvdFixture)
	require.Len(t, vulns, 1)
	entries, err := Transformer(cfg)(vulns[0], inputProviderState("nvd"))
	require.NoError(t, err)
	_, cpes, pkgs = affectedRows(t, entries)
	return cpes, pkgs
}

// the NVD and CVE 5 inputs are unmodified records for the same CVE
func TestTransform_withCNAIndex(t *testing.T) {
	tests := []struct {
		name               string
		cve                string
		wantCPEs           []string
		wantPackages       []string
		sameCPEsAsNVDAlone bool
		// wantCPEsWithoutIndex are the NVD rows, where the index replaces them
		wantCPEsWithoutIndex []string
	}{
		{
			name: "NVD has no configurations, so the CNA's cpeApplicability gives the CPE row",
			cve:  "CVE-2026-85091",
			wantCPEs: []string{
				`cpe(ranges={ >= 1.3.1.2, <= 1.3.2} (<nil>), cves=CVE-2026-85091, cpe="cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*", vuln=0)`,
			},
			// the only affected entry is a pkg:github purl
		},
		{
			name: "NVD configurations win over cpeApplicability, and the CNA still adds a package row",
			cve:  "CVE-2026-53835",
			wantCPEs: []string{
				`cpe(ranges={ < 2026.5.6} (fixed in 2026.5.6), cves=CVE-2026-53835, cpe="cpe:2.3:a:openclaw:openclaw:*:*:*:*:*:node.js:*:*", vuln=0)`,
			},
			wantPackages: []string{
				`package(ranges={npm < 2026.5.6} (fixed in 2026.5.6), cves=CVE-2026-53835, os=0, pkg="npm/openclaw", vuln=0)`,
			},
			sameCPEsAsNVDAlone: true,
		},
		{
			// the CNA's only match is adminer:adminer:- with no version range
			name: "a CNA CPE match with no version range gives no CPE row",
			cve:  "CVE-2026-34967",
		},
		{
			name: "Linux kernel cpeApplicability is not used",
			cve:  "CVE-2026-98165",
		},
		{
			name: "package rows are added next to the CPE rows of an analyzed CVE",
			cve:  "CVE-2026-59650",
			wantCPEs: []string{
				`cpe(ranges={ < 1.85} (fixed in 1.85), cves=CVE-2026-59650, cpe="cpe:2.3:a:bouncycastle:bc-java:*:*:*:*:*:*:*:*", vuln=0)`,
				`cpe(ranges={ <= 2.73.11} (<nil>), cves=CVE-2026-59650, cpe="cpe:2.3:a:bouncycastle:bouncy_castle_for_java_lts:*:*:*:*:*:*:*:*", vuln=0)`,
			},
			wantPackages: []string{
				`package(ranges={maven < 1.85} (fixed in 1.85), cves=CVE-2026-59650, os=0, pkg="java-archive/org.bouncycastle:bcprov-jdk18on", vuln=0)`,
				`package(ranges={maven >= 2.73.0, < 2.73.12} (fixed in 2.73.12), cves=CVE-2026-59650, os=0, pkg="java-archive/org.bouncycastle:bcprov-lts8on", vuln=0)`,
			},
			sameCPEsAsNVDAlone: true,
		},
		{
			name: "collectionURL with a trailing slash",
			cve:  "CVE-2026-41608",
			wantCPEs: []string{
				`cpe(ranges={ < 0.24.0} (fixed in 0.24.0), cves=CVE-2026-41608, cpe="cpe:2.3:a:apache:thrift:*:*:*:*:*:*:*:*", vuln=0)`,
			},
			wantPackages: []string{
				`package(ranges={pypi < 0.24.0} (fixed in 0.24.0), cves=CVE-2026-41608, os=0, pkg="python/thrift", vuln=0)`,
			},
			sameCPEsAsNVDAlone: true,
		},
		{
			name: "collectionURL with no trailing slash",
			cve:  "CVE-2026-66053",
			wantCPEs: []string{
				`cpe(ranges={ < 0.24.0} (fixed in 0.24.0), cves=CVE-2026-66053, cpe="cpe:2.3:a:apache:thrift:*:*:*:*:*:*:*:*", vuln=0)`,
			},
			wantPackages: []string{
				`package(ranges={pypi < 0.24.0} (fixed in 0.24.0), cves=CVE-2026-66053, os=0, pkg="python/thrift", vuln=0)`,
			},
			sameCPEsAsNVDAlone: true,
		},

		// the cases below are unmodified records from the published dataset, whose `anchoreadp` container adds
		// cpeApplicability and an affected list that replaces the CNA's
		{
			name: "the anchoreadp cpeApplicability wins over NVD configurations, and names other products",
			cve:  "CVE-2026-61487",
			wantCPEs: []string{
				`cpe(ranges={maven < 5.19.9} (fixed in 5.19.9), {maven >= 6.0.0, < 6.2.8} (fixed in 6.2.8), cves=CVE-2026-61487, cpe="cpe:2.3:a:apache:activemq:*:*:*:*:*:maven:*:*", vuln=0)`,
				`cpe(ranges={maven < 5.19.9} (fixed in 5.19.9), {maven >= 6.0.0, < 6.2.8} (fixed in 6.2.8), cves=CVE-2026-61487, cpe="cpe:2.3:a:apache:activemq_broker:*:*:*:*:*:maven:*:*", vuln=0)`,
				`cpe(ranges={maven < 5.19.9} (fixed in 5.19.9), {maven >= 6.0.0, < 6.2.8} (fixed in 6.2.8), cves=CVE-2026-61487, cpe="cpe:2.3:a:org.apache.activemq:activemq-all:*:*:*:*:*:maven:*:*", vuln=0)`,
				`cpe(ranges={maven < 5.19.9} (fixed in 5.19.9), {maven >= 6.0.0, < 6.2.8} (fixed in 6.2.8), cves=CVE-2026-61487, cpe="cpe:2.3:a:org.apache.activemq:activemq-broker:*:*:*:*:*:maven:*:*", vuln=0)`,
				`cpe(ranges={maven < 5.19.9} (fixed in 5.19.9), {maven >= 6.0.0, < 6.2.8} (fixed in 6.2.8), cves=CVE-2026-61487, cpe="cpe:2.3:a:org.apache.activemq:apache-activemq:*:*:*:*:*:maven:*:*", vuln=0)`,
			},
			wantPackages: []string{
				`package(ranges={maven < 5.19.9} (fixed in 5.19.9), {maven >= 6.0.0, < 6.2.8} (fixed in 6.2.8), cves=CVE-2026-61487, os=0, pkg="java-archive/org.apache.activemq:activemq-all", vuln=0)`,
				`package(ranges={maven < 5.19.9} (fixed in 5.19.9), {maven >= 6.0.0, < 6.2.8} (fixed in 6.2.8), cves=CVE-2026-61487, os=0, pkg="java-archive/org.apache.activemq:activemq-broker", vuln=0)`,
				`package(ranges={maven < 5.19.9} (fixed in 5.19.9), {maven >= 6.0.0, < 6.2.8} (fixed in 6.2.8), cves=CVE-2026-61487, os=0, pkg="java-archive/org.apache.activemq:apache-activemq", vuln=0)`,
			},
			wantCPEsWithoutIndex: []string{
				`cpe(ranges={ < 5.19.9} (fixed in 5.19.9), { >= 6.0.0, < 6.2.8} (fixed in 6.2.8), cves=CVE-2026-61487, cpe="cpe:2.3:a:apache:activemq:*:*:*:*:*:*:*:*", vuln=0)`,
				`cpe(ranges={ < 5.19.9} (fixed in 5.19.9), { >= 6.0.0, < 6.2.8} (fixed in 6.2.8), cves=CVE-2026-61487, cpe="cpe:2.3:a:apache:activemq_all:*:*:*:*:*:*:*:*", vuln=0)`,
				`cpe(ranges={ < 5.19.9} (fixed in 5.19.9), { >= 6.0.0, < 6.2.8} (fixed in 6.2.8), cves=CVE-2026-61487, cpe="cpe:2.3:a:apache:activemq_broker:*:*:*:*:*:*:*:*", vuln=0)`,
			},
		},
		{
			// the anchoreadp entry's only match is the non-vulnerable atlassian:jira_align < 11.16.1, and the NVD record
			// is the one NVD published, with a vulnerable jira_align >= 11.14.0, < 11.16.1
			name: "an anchoreadp cpeApplicability with only non-vulnerable matches keeps the NVD configurations out",
			cve:  "CVE-2025-22170",
			wantCPEsWithoutIndex: []string{
				`cpe(ranges={ >= 11.14.0, < 11.16.1} (fixed in 11.16.1), cves=CVE-2025-22170, cpe="cpe:2.3:a:atlassian:jira_align:*:*:*:*:*:*:*:*", vuln=0)`,
			},
		},
		{
			name: "NVD has no configurations and the CNA has no cpeApplicability, so the anchoreadp one gives the CPE rows",
			cve:  "CVE-2026-92789",
			wantCPEs: []string{
				`cpe(ranges={maven <= 7.1.4} (<nil>), cves=CVE-2026-92789, cpe="cpe:2.3:a:graylog:graylog:*:*:*:*:*:maven:*:*", vuln=0)`,
				`cpe(ranges={maven <= 7.1.4} (<nil>), cves=CVE-2026-92789, cpe="cpe:2.3:a:org.graylog2:graylog2-server:*:*:*:*:*:maven:*:*", vuln=0)`,
			},
			wantPackages: []string{
				`package(ranges={maven <= 7.1.4} (<nil>), cves=CVE-2026-92789, os=0, pkg="java-archive/org.graylog2:graylog2-server", vuln=0)`,
			},
		},
		{
			// the CNA's ranges start at 12.1.2 and the anchoreadp ones at 12.1.0
			name: "anchoreadp cpeApplicability wins over a different CNA one",
			cve:  "CVE-2026-0229",
			wantCPEs: []string{
				`cpe(ranges={ >= 11.2.0, < 11.2.10} (fixed in 11.2.10), { >= 12.1.0, < 12.1.4} (fixed in 12.1.4), cves=CVE-2026-0229, cpe="cpe:2.3:o:palo_alto_networks:pan-os:*:*:*:*:*:*:*:*", vuln=0)`,
			},
		},
		{
			name: "anchoreadp purls replace CNA entries that name only a product",
			cve:  "CVE-2026-47392",
			wantCPEs: []string{
				`cpe(ranges={python < 4.6.40} (fixed in 4.6.40), cves=CVE-2026-47392, cpe="cpe:2.3:a:praison:praisonai:*:*:*:*:*:python:*:*", vuln=0)`,
				`cpe(ranges={python < 1.6.40} (fixed in 1.6.40), cves=CVE-2026-47392, cpe="cpe:2.3:a:praison:praisonaiagents:*:*:*:*:*:python:*:*", vuln=0)`,
			},
			wantPackages: []string{
				`package(ranges={pypi < 4.6.40} (fixed in 4.6.40), cves=CVE-2026-47392, os=0, pkg="python/praisonai", vuln=0)`,
				`package(ranges={pypi < 1.6.40} (fixed in 1.6.40), cves=CVE-2026-47392, os=0, pkg="python/praisonaiagents", vuln=0)`,
			},
		},
		{
			name: "anchoreadp ranges replace CNA versions written as free text",
			cve:  "CVE-2025-7783",
			wantPackages: []string{
				`package(ranges={npm < 2.5.4} (fixed in 2.5.4), {npm >= 3.0.0, < 3.0.4} (fixed in 3.0.4), {npm >= 4.0.0, < 4.0.4} (fixed in 4.0.4), cves=CVE-2025-7783, os=0, pkg="npm/form-data", vuln=0)`,
			},
		},
		{
			// NVD names apache:seata with no target_sw
			name: "anchoreadp names a different package than the CNA, and only it gets rows",
			cve:  "CVE-2025-32897",
			wantCPEs: []string{
				`cpe(ranges={maven >= 2.0.0, < 2.3.0} (fixed in 2.3.0), cves=CVE-2025-32897, cpe="cpe:2.3:a:apache:seata:*:*:*:*:*:maven:*:*", vuln=0)`,
				`cpe(ranges={maven >= 2.0.0, < 2.3.0} (fixed in 2.3.0), cves=CVE-2025-32897, cpe="cpe:2.3:a:org.apache.seata:seata-config-core:*:*:*:*:*:maven:*:*", vuln=0)`,
			},
			wantPackages: []string{
				`package(ranges={maven >= 2.0.0, < 2.3.0} (fixed in 2.3.0), cves=CVE-2025-32897, os=0, pkg="java-archive/org.apache.seata:seata-config-core", vuln=0)`,
			},
			wantCPEsWithoutIndex: []string{
				`cpe(ranges={ >= 2.0.0, < 2.3.0} (fixed in 2.3.0), cves=CVE-2025-32897, cpe="cpe:2.3:a:apache:seata:*:*:*:*:*:*:*:*", vuln=0)`,
			},
		},
		{
			name: "anchoreadp adds crate entries the CNA names under another product",
			cve:  "CVE-2026-40034",
			wantCPEs: []string{
				`cpe(ranges={ < 0.5.21} (fixed in 0.5.21), cves=CVE-2026-40034, cpe="cpe:2.3:a:gitoxidelabs:gitoxide:*:*:*:*:*:*:*:*", vuln=0)`,
			},
			wantPackages: []string{
				`package(ranges={cargo < 0.5.21} (fixed in 0.5.21), cves=CVE-2026-40034, os=0, pkg="rust-crate/gitoxide", vuln=0)`,
				`package(ranges={cargo < 0.84.0} (fixed in 0.84.0), cves=CVE-2026-40034, os=0, pkg="rust-crate/gix", vuln=0)`,
				`package(ranges={cargo < 0.29.0} (fixed in 0.29.0), cves=CVE-2026-40034, os=0, pkg="rust-crate/gix-submodule", vuln=0)`,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.cve, func(t *testing.T) {
			fixture := "testdata/cna/nvd/" + tt.cve + ".json"
			cpes, pkgs := transformWithCNA(t, fixture, tt.cve)
			require.Equal(t, tt.wantCPEs, cpes)
			require.Equal(t, tt.wantPackages, pkgs)

			// the index is consumed by the NVD record it belongs to
			aloneCPEs, alonePkgs := transformWithCNA(t, fixture)
			require.Empty(t, alonePkgs, "no index means no CNA package rows")
			switch {
			case tt.sameCPEsAsNVDAlone:
				require.Equal(t, aloneCPEs, cpes)
			case tt.wantCPEsWithoutIndex != nil:
				require.Equal(t, tt.wantCPEsWithoutIndex, aloneCPEs)
			default:
				require.Empty(t, aloneCPEs, "NVD has no configurations, so there are no CPE rows without the index")
			}
		})
	}
}

// each container that changed the NVD record gets one modification linking the record its data came from
func TestTransform_withCNAIndexRecordsModifications(t *testing.T) {
	const cveRecord = "https://www.cve.org/CVERecord?id="
	const enriched = "https://github.com/anchore/dataset-security-cve5-enriched/blob/main/data/"

	tests := []struct {
		name string
		cve  string
		want []db.Modification
	}{
		{
			name: "a CNA package row",
			cve:  "CVE-2026-53835",
			want: []db.Modification{{
				URL:     cveRecord + "CVE-2026-53835",
				Changes: []string{"added package npm:openclaw from cna affected[]"},
			}},
		},
		{
			name: "anchoreadp CPE rows in place of NVD configurations, and anchoreadp package rows",
			cve:  "CVE-2026-61487",
			want: []db.Modification{{
				URL: enriched + "2026/61/CVE-2026-61487.json",
				Changes: []string{
					"replaced NVD configurations with anchoreadp cpeApplicability",
					// in the order of the affected[] entries
					"added package java-archive:org.apache.activemq:activemq-broker from anchoreadp affected[]",
					"added package java-archive:org.apache.activemq:activemq-all from anchoreadp affected[]",
					"added package java-archive:org.apache.activemq:apache-activemq from anchoreadp affected[]",
				},
			}},
		},
		{
			name: "CNA CPE rows",
			cve:  "CVE-2026-85091",
			want: []db.Modification{{
				URL:     cveRecord + "CVE-2026-85091",
				Changes: []string{"added CPE rows from cna cpeApplicability: the NVD record has no configurations"},
			}},
		},
		{
			name: "anchoreadp CPE and package rows",
			cve:  "CVE-2026-92789",
			want: []db.Modification{{
				URL: enriched + "2026/92/CVE-2026-92789.json",
				Changes: []string{
					"added CPE rows from anchoreadp cpeApplicability: the NVD record has no configurations",
					"added package java-archive:org.graylog2:graylog2-server from anchoreadp affected[]",
				},
			}},
		},
		{
			name: "an anchoreadp cpeApplicability with only non-vulnerable matches replaces vulnerable NVD configurations",
			cve:  "CVE-2025-22170",
			want: []db.Modification{{
				URL:     enriched + "2025/22/CVE-2025-22170.json",
				Changes: []string{"replaced NVD configurations with anchoreadp cpeApplicability"},
			}},
		},
		{
			// both name google:chrome < 157.0.8103.38, and the anchoreadp affected[] names no package
			name: "an anchoreadp cpeApplicability with the same vulnerable matches as NVD's records nothing",
			cve:  "CVE-2026-121049",
		},
		{
			name: "a CVE 5 record that adds no row",
			cve:  "CVE-2026-34967",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := defaultConfig()
			cfg.CNA = newTestIndex(t, tt.cve)
			vulns := loadFixture(t, "testdata/cna/nvd/"+tt.cve+".json")
			require.Len(t, vulns, 1)
			entries, err := Transformer(cfg)(vulns[0], inputProviderState("nvd"))
			require.NoError(t, err)
			vuln, _, _ := affectedRows(t, entries)
			require.Equal(t, tt.want, vuln.BlobValue.Modifications)
		})
	}
}

// a CVE the anchoreadp entry suppresses gets no rows from any source, and the NVD record says why
func TestTransform_withCNAIndexSuppressed(t *testing.T) {
	const enriched = "https://github.com/anchore/dataset-security-cve5-enriched/blob/main/data/"

	tests := []struct {
		name string
		cve  string
		want []db.Modification
	}{
		{
			// the anchoreadp entry and the CNA both have a vulnerable wordpress:wordpress cpeApplicability
			name: "suppressed with vulnerable anchoreadp CPEs",
			cve:  "CVE-2025-54352",
			want: []db.Modification{{
				URL:     enriched + "2025/54/CVE-2025-54352.json",
				Changes: []string{"suppressed by anchoreadp: Not intention to change this behaviour upstream"},
			}},
		},
		{
			// the anchoreadp entry holds only the suppression, and the CNA's affected[] names no package
			name: "suppressed with nothing else in the anchoreadp entry",
			cve:  "CVE-2014-2649",
			want: []db.Modification{{
				URL:     enriched + "2014/2/CVE-2014-2649.json",
				Changes: []string{"suppressed by anchoreadp: This does not affect the Linux Kernel"},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := defaultConfig()
			cfg.CNA = newTestIndex(t, tt.cve)
			vulns := loadFixture(t, "testdata/cna/nvd/"+tt.cve+".json")
			require.Len(t, vulns, 1)
			entries, err := Transformer(cfg)(vulns[0], inputProviderState("nvd"))
			require.NoError(t, err)
			vuln, cpes, pkgs := affectedRows(t, entries)
			require.Empty(t, cpes)
			require.Empty(t, pkgs)
			require.Equal(t, tt.want, vuln.BlobValue.Modifications)
		})
	}
}

// captureWarnings sends warn logs to a file for the rest of the test, and returns a func reading it.
func captureWarnings(t *testing.T) func() string {
	t.Helper()
	// not t.TempDir: the logrus adapter never closes its file, and Windows cannot remove an open file
	dir, err := os.MkdirTemp("", "nvd-warnings")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	logFile := filepath.Join(dir, "log.txt")
	l, err := logrusadapter.New(logrusadapter.Config{FileLocation: logFile, Level: logger.WarnLevel})
	require.NoError(t, err)
	log.Set(l)
	t.Cleanup(func() { log.Set(discard.New()) })
	return func() string {
		b, err := os.ReadFile(logFile)
		require.NoError(t, err)
		return string(b)
	}
}

// transformCPEs transforms an NVD record, with the CVE 5 record of the same CVE in the index when withIndex is set,
// and returns the vulnerability and its CPE rows.
func transformCPEs(t *testing.T, cve string, withIndex bool) (*db.VulnerabilityHandle, []db.AffectedCPEHandle) {
	t.Helper()
	cfg := defaultConfig()
	if withIndex {
		cfg.CNA = newTestIndex(t, cve)
	}
	vulns := loadFixture(t, "testdata/cna/nvd/"+cve+".json")
	require.Len(t, vulns, 1)
	entries, err := Transformer(cfg)(vulns[0], inputProviderState("nvd"))
	require.NoError(t, err)
	require.Len(t, entries, 1)
	re, ok := entries[0].Data.(transformers.RelatedEntries)
	require.True(t, ok)
	var cpes []db.AffectedCPEHandle
	for _, r := range re.Related {
		if h, ok := r.(db.AffectedCPEHandle); ok {
			cpes = append(cpes, h)
		}
	}
	return re.VulnerabilityHandle, cpes
}

// the CVE keeps exactly its NVD CPE rows, platform qualifiers and fix dates included, when the anchoreadp vulnerable
// matches equal NVD's, or when they differ and one of them has a bound that cannot be used
func TestTransform_withCNAIndexKeepsNVDRows(t *testing.T) {
	tests := []struct {
		name string
		cve  string
		// wantWarning is what the one warning naming the CVE holds, or nil when no warning names it
		wantWarning []string
		// check is a property of the NVD rows that the anchoreadp rows lack
		check func(t *testing.T, cpes []db.AffectedCPEHandle)
	}{
		{
			// both name google:chrome < 62.0.3202.74, and only NVD's runs on chrome_os
			name: "equal vulnerable matches keep NVD's running-on node",
			cve:  "CVE-2017-15402",
			check: func(t *testing.T, cpes []db.AffectedCPEHandle) {
				require.Len(t, cpes, 1)
				require.NotNil(t, cpes[0].BlobValue.Qualifiers)
				require.Equal(t, []string{"cpe:2.3:o:google:chrome_os:*:*:*:*:*:*:*:*"}, cpes[0].BlobValue.Qualifiers.PlatformCPEs)
			},
		},
		{
			// anchoreadp names palo_alto_networks:globalprotect_app with build numbers in its upper bounds, and NVD
			// enumerates paloaltonetworks:globalprotect versions
			name: "differing vulnerable matches with an anchoreadp bound that cannot be used",
			cve:  "CVE-2026-0295",
			wantWarning: []string{
				"6.3.3-h14 (6.3.3-1121)",
				"version bound holds characters other than letters, digits and . _ + -",
				"refused=52",
			},
		},
		{
			// both name the same five ashlar products with versionEndExcluding "12 sp2 build (1204.200)"
			name: "equal vulnerable matches with a bound that cannot be used on both sides",
			cve:  "CVE-2023-39943",
			check: func(t *testing.T, cpes []db.AffectedCPEHandle) {
				require.Len(t, cpes, 5)
				for _, h := range cpes {
					for _, r := range h.BlobValue.Ranges {
						require.NotNil(t, r.Fix)
						require.NotNil(t, r.Fix.Detail)
						require.NotNil(t, r.Fix.Detail.Available)
						require.NotNil(t, r.Fix.Detail.Available.Date)
						require.Equal(t, "2025-09-04", r.Fix.Detail.Available.Date.Format("2006-01-02"), h.CPE.String())
					}
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.cve, func(t *testing.T) {
			warnings := captureWarnings(t)
			vuln, cpes := transformCPEs(t, tt.cve, true)
			_, nvdCPEs := transformCPEs(t, tt.cve, false)

			require.Equal(t, nvdCPEs, cpes)
			for _, m := range vuln.BlobValue.Modifications {
				require.NotContains(t, m.Changes, "replaced NVD configurations with anchoreadp cpeApplicability")
			}
			if tt.check != nil {
				tt.check(t, cpes)
			}

			naming := linesNaming(warnings(), tt.cve)
			if tt.wantWarning == nil {
				require.Empty(t, naming)
				return
			}
			require.Len(t, naming, 1)
			for _, s := range tt.wantWarning {
				require.Contains(t, naming[0], s)
			}
		})
	}
}

func linesNaming(text, cve string) []string {
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, cve) {
			lines = append(lines, line)
		}
	}
	return lines
}

// with no NVD configurations to fall back on, the anchoreadp matches are used as they are, refused bounds included
func TestTransform_withCNAIndexRefusedBoundWithoutNVDConfigurations(t *testing.T) {
	const cve = "CVE-2026-0295"
	warnings := captureWarnings(t)
	cfg := defaultConfig()
	cfg.CNA = newTestIndex(t, cve)
	vulns := loadFixture(t, "testdata/cna/nvd/"+cve+".json")
	require.Len(t, vulns, 1)
	// a declared edit: the published NVD record has configurations, and none of the CVEs with a refused anchoreadp
	// bound in the 2026-12-03 data lacks them
	vulns[0].Configurations = nil

	entries, err := Transformer(cfg)(vulns[0], inputProviderState("nvd"))
	require.NoError(t, err)
	vuln, cpes, _ := affectedRows(t, entries)

	require.NotEmpty(t, cpes)
	for _, c := range cpes {
		require.Contains(t, c, "cpe:2.3:a:palo_alto_networks:globalprotect_app:")
	}
	require.Contains(t, strings.Join(cpes, "\n"), "< 6.3.3-h14 (6.3.3-1121)")
	require.Len(t, vuln.BlobValue.Modifications, 1)
	require.Equal(t, []string{"added CPE rows from anchoreadp cpeApplicability: the NVD record has no configurations"}, vuln.BlobValue.Modifications[0].Changes)
	require.Empty(t, linesNaming(warnings(), cve))
}

func TestTransform_withCNAIndexConsumesRecord(t *testing.T) {
	cfg := defaultConfig()
	cfg.CNA = newTestIndex(t, "CVE-2026-85091", "CVE-2026-59650")

	vulns := loadFixture(t, "testdata/cna/nvd/CVE-2026-85091.json")
	_, err := Transformer(cfg)(vulns[0], inputProviderState("nvd"))
	require.NoError(t, err)

	left := cfg.CNA.leftovers()
	require.Len(t, left, 1)
	require.Equal(t, "CVE-2026-59650", left[0].id)
}

// a Config with only CNA set is not the zero value, so each unset field takes its default on its own
func TestTransformer_configWithOnlyCNA(t *testing.T) {
	cfg := Config{CNA: newTestIndex(t, "CVE-2026-85091", "CVE-2026-59650")}

	vulns := loadFixture(t, "testdata/cna/nvd/CVE-2026-85091.json")
	var entries []data.Entry
	require.NotPanics(t, func() {
		var err error
		entries, err = Transformer(cfg)(vulns[0], inputProviderState("nvd"))
		require.NoError(t, err)
	})
	require.NotEmpty(t, entries)

	left := cfg.CNA.leftovers()
	require.Len(t, left, 1)
	require.NotPanics(t, func() {
		require.NotEmpty(t, transformCVE5Only(Config{CNA: cfg.CNA}, left[0], inputProviderState("nvd")))
	})
}

// a Config that is zero apart from CNA keeps the full default, which infers fix versions
func TestTransformer_zeroConfigInfersFixVersions(t *testing.T) {
	for name, cfg := range map[string]Config{
		"zero config":  {},
		"only CNA set": {CNA: newTestIndex(t, "CVE-2026-59650")},
	} {
		t.Run(name, func(t *testing.T) {
			// the NVD bc-java match is bounded only by versionEndExcluding 1.85, so its fix is inferred, never stated
			vulns := loadFixture(t, "testdata/cna/nvd/CVE-2026-59650.json")
			entries, err := Transformer(cfg)(vulns[0], inputProviderState("nvd"))
			require.NoError(t, err)
			require.Len(t, entries, 1)

			fixes := map[string]string{}
			for _, rel := range entries[0].Data.(transformers.RelatedEntries).Related {
				if h, ok := rel.(db.AffectedCPEHandle); ok {
					for _, r := range h.BlobValue.Ranges {
						if r.Fix != nil {
							fixes[r.Version.Constraint] = r.Fix.Version
						}
					}
				}
			}
			require.Equal(t, "1.85", fixes["< 1.85"])
		})
	}
}

func TestTransformCVE5Only(t *testing.T) {
	cfg := defaultConfig()
	state := inputProviderState("nvd")

	t.Run("package rows from a CVE 5 record alone", func(t *testing.T) {
		entries := transformCVE5Only(cfg, project(loadCVE5Fixture(t, "CVE-2026-59650")), state)
		vuln, cpes, pkgs := affectedRows(t, entries)

		require.Equal(t, "CVE-2026-59650", vuln.Name)
		require.Equal(t, "nvd", vuln.ProviderID)
		require.Equal(t, expectedProvider("nvd"), vuln.Provider)
		require.Equal(t, db.UnknownVulnerabilityStatus, vuln.Status)
		require.Equal(t, timeRef(time.Date(2026, 8, 3, 0, 42, 46, 157000000, time.UTC)), vuln.PublishedDate)
		require.Equal(t, timeRef(time.Date(2026, 8, 3, 13, 32, 53, 676000000, time.UTC)), vuln.ModifiedDate)
		require.Empty(t, vuln.BlobValue.Severities, "CNA metrics are not used")
		require.Equal(t, "CVE-2026-59650", vuln.BlobValue.ID)
		require.Equal(t, []string{"bcorg"}, vuln.BlobValue.Assigners)
		require.Contains(t, vuln.BlobValue.Description, "Bouncy Castle for Java before 1.85")
		require.NotEmpty(t, vuln.BlobValue.References)
		require.Equal(t, []db.Modification{{
			URL:     "https://www.cve.org/CVERecord?id=CVE-2026-59650",
			Changes: []string{"built from the CVE record: NVD has no record of this CVE"},
		}}, vuln.BlobValue.Modifications)

		require.Empty(t, cpes, "this record has no cpeApplicability")
		require.Equal(t, []string{
			`package(ranges={maven < 1.85} (fixed in 1.85), cves=CVE-2026-59650, os=0, pkg="java-archive/org.bouncycastle:bcprov-jdk18on", vuln=0)`,
			`package(ranges={maven >= 2.73.0, < 2.73.12} (fixed in 2.73.12), cves=CVE-2026-59650, os=0, pkg="java-archive/org.bouncycastle:bcprov-lts8on", vuln=0)`,
		}, pkgs)
	})

	t.Run("CPE rows from cpeApplicability", func(t *testing.T) {
		_, cpes, pkgs := affectedRows(t, transformCVE5Only(cfg, project(loadCVE5Fixture(t, "CVE-2026-85091")), state))
		require.Equal(t, []string{
			`cpe(ranges={ >= 1.3.1.2, <= 1.3.2} (<nil>), cves=CVE-2026-85091, cpe="cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*", vuln=0)`,
		}, cpes)
		require.Empty(t, pkgs)
	})

	t.Run("anchoreadp cpeApplicability and affected list from a published record", func(t *testing.T) {
		p, ok := newTestIndex(t, "CVE-2026-92789").take("CVE-2026-92789")
		require.True(t, ok)
		_, cpes, pkgs := affectedRows(t, transformCVE5Only(cfg, p, state))
		require.Equal(t, []string{
			`cpe(ranges={maven <= 7.1.4} (<nil>), cves=CVE-2026-92789, cpe="cpe:2.3:a:graylog:graylog:*:*:*:*:*:maven:*:*", vuln=0)`,
			`cpe(ranges={maven <= 7.1.4} (<nil>), cves=CVE-2026-92789, cpe="cpe:2.3:a:org.graylog2:graylog2-server:*:*:*:*:*:maven:*:*", vuln=0)`,
		}, cpes)
		require.Equal(t, []string{
			`package(ranges={maven <= 7.1.4} (<nil>), cves=CVE-2026-92789, os=0, pkg="java-archive/org.graylog2:graylog2-server", vuln=0)`,
		}, pkgs)
	})

	t.Run("Linux kernel cpeApplicability alone yields no entry", func(t *testing.T) {
		require.Empty(t, transformCVE5Only(cfg, project(loadCVE5Fixture(t, "CVE-2026-31391")), state))
	})

	t.Run("a record the anchoreadp entry suppresses yields no entry", func(t *testing.T) {
		p, ok := newTestIndex(t, "CVE-2025-54352").take("CVE-2025-54352")
		require.True(t, ok)
		require.Empty(t, transformCVE5Only(cfg, p, state))
	})

	t.Run("a record with no usable entries yields no entry", func(t *testing.T) {
		require.Empty(t, transformCVE5Only(cfg, project(loadCVE5Fixture(t, "CVE-2026-13500")), state))
		require.Empty(t, transformCVE5Only(cfg, project(loadCVE5Fixture(t, "CVE-2026-25904")), state), "the only item has no bound")
	})
}
