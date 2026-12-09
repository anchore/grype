//nolint:goconst
package v6

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/anchore/grype/grype/internal/architecture"
	"github.com/anchore/syft/syft/pkg"
)

// Distro identifiers that appear repeatedly below as operating system aliases and,
// in vulnerability.go, as provider IDs when reconstructing legacy namespaces.
const (
	rhelDistro         = "rhel"
	oracleDistro       = "oracle"
	postmarketOSDistro = "postmarketos"
)

// TODO: in a future iteration these should be raised up more explicitly by the vunnel providers
func KnownOperatingSystemSpecifierOverrides() []OperatingSystemSpecifierOverride {
	strRef := func(s string) *string {
		return &s
	}
	return []OperatingSystemSpecifierOverride{
		// redhat clones or otherwise shared vulnerability data
		{Alias: "centos", ReplacementName: strRef(rhelDistro)},
		{Alias: "rocky", ReplacementName: strRef(rhelDistro)},
		{Alias: "rockylinux", ReplacementName: strRef(rhelDistro)}, // non-standard, but common (dockerhub uses "rockylinux")
		{Alias: "alma", ReplacementName: strRef(rhelDistro)},
		{Alias: "almalinux", ReplacementName: strRef(rhelDistro)}, // non-standard, but common (dockerhub uses "almalinux")
		{Alias: "scientific", ReplacementName: strRef(rhelDistro)},
		{Alias: "sl", ReplacementName: strRef(rhelDistro)}, // non-standard, but common (dockerhub uses "sl")
		{Alias: "gentoo", ReplacementName: strRef(rhelDistro)},

		// Alternaitve distros that should match against the debian vulnerability data
		{Alias: "raspbian", ReplacementName: strRef("debian")},

		// to remain backwards compatible, we need to keep old clients from ignoring EUS data.
		// we do this by diverting any requests for a specific major.minor version of rhel to only
		// use the major version. But, this only applies to clients before v6.0.3 DB schema version.
		// Why 6.0.3? This is when OS channel was introduced, which grype-db will leverage, and add additional
		// rhel rows to the DB, all which have major.minor versions. This means that any old client (which wont
		// see the new channel column) will assume during OS resolution that there is major.minor vuln data
		// that should be used (which is incorrect).
		{Alias: rhelDistro, VersionPattern: `^\d+\.\d+`, ReplacementMinorVersion: strRef(""), ApplicableClientDBSchemas: "< 6.0.3"},
		// we pass in the distro.Type into the search specifier, not a raw release-id
		{Alias: "redhat", VersionPattern: `^\d+\.\d+`, ReplacementMinorVersion: strRef(""), ReplacementName: strRef(rhelDistro), ApplicableClientDBSchemas: "< 6.0.3"},
		// hummingbird is a rolling distro
		{Alias: "hummingbird", Rolling: true},

		// alpine family
		{Alias: "alpine", VersionPattern: `.*_alpha.*`, ReplacementLabelVersion: strRef("edge"), Rolling: true},
		{Alias: "wolfi", Rolling: true},
		{Alias: "chainguard", Rolling: true},
		{Alias: "secureos", Rolling: true},

		// others
		{Alias: "archlinux", Rolling: true},
		{Alias: "minimos", Rolling: true},
		{Alias: "arch", ReplacementName: strRef("archlinux"), Rolling: true}, // os-release ID=arch, but namespace uses archlinux
		{Alias: oracleDistro, ReplacementName: strRef("ol")},                 // non-standard, but common
		{Alias: "oraclelinux", ReplacementName: strRef("ol")},                // non-standard, but common (dockerhub uses "oraclelinux")
		{Alias: "amazon", ReplacementName: strRef("amzn")},                   // non-standard, but common
		{Alias: "amazonlinux", ReplacementName: strRef("amzn")},              // non-standard, but common (dockerhub uses "amazonlinux")
		{Alias: "echo", Rolling: true, ReplacementLabelVersion: strRef("")},
		// TODO: forky is a placeholder for now, but should be updated to sid when the time comes
		// this needs to be automated, but isn't clear how to do so since you'll see things like this:
		//
		// ❯ docker run --rm debian:sid cat /etc/os-release | grep VERSION_CODENAME
		//   VERSION_CODENAME=forky
		// ❯ docker run --rm debian:testing cat /etc/os-release | grep VERSION_CODENAME
		//   VERSION_CODENAME=forky
		//
		// ❯ curl -s http://deb.debian.org/debian/dists/testing/Release | grep '^Codename:'
		//   Codename: forky
		// ❯ curl -s http://deb.debian.org/debian/dists/sid/Release | grep '^Codename:'
		//   Codename: sid
		//
		// depending where the team is during the development cycle you will see different behavior, making automating
		// this a little challenging.
		{Alias: "debian", Codename: "forky", Rolling: true, ReplacementLabelVersion: strRef("unstable")}, // is currently sid, which is considered rolling

		// postmarketOS: map to correct underlying base alpine release version per https://wiki.postmarketos.org/wiki/Releases
		// NOTE: These are not the values as-is from the corresponding /etc/os-release files, these are the values after grype has parsed
		// the raw linux.Release objects from syft into grype Distro objects, so for instance the v prefix on the postmarketos VERSION_ID fields
		// is removed here.

		// edge is specified in the VERSION_ID field pf the /etc/os-release file for postmarketos, and there is no codename; however,
		// to be resilient handle both cases where edge may be parsed as the raw version or as the codename
		{Alias: postmarketOSDistro, Version: "edge", ReplacementName: strRef("alpine"), ReplacementLabelVersion: strRef("edge"), Rolling: true},
		{Alias: postmarketOSDistro, Codename: "edge", ReplacementName: strRef("alpine"), ReplacementLabelVersion: strRef("edge"), Rolling: true},

		{Alias: postmarketOSDistro, Version: "25.12", ReplacementName: strRef("alpine"), ReplacementMajorVersion: strRef("3"), ReplacementMinorVersion: strRef("23")},
		{Alias: postmarketOSDistro, Version: "25.06", ReplacementName: strRef("alpine"), ReplacementMajorVersion: strRef("3"), ReplacementMinorVersion: strRef("22")},
		{Alias: postmarketOSDistro, Version: "24.12", ReplacementName: strRef("alpine"), ReplacementMajorVersion: strRef("3"), ReplacementMinorVersion: strRef("21")},
		{Alias: postmarketOSDistro, Version: "24.06", ReplacementName: strRef("alpine"), ReplacementMajorVersion: strRef("3"), ReplacementMinorVersion: strRef("20")},
		{Alias: postmarketOSDistro, Version: "23.12", ReplacementName: strRef("alpine"), ReplacementMajorVersion: strRef("3"), ReplacementMinorVersion: strRef("19")},
		{Alias: postmarketOSDistro, Version: "23.06", ReplacementName: strRef("alpine"), ReplacementMajorVersion: strRef("3"), ReplacementMinorVersion: strRef("18")},
		{Alias: postmarketOSDistro, Version: "22.12", ReplacementName: strRef("alpine"), ReplacementMajorVersion: strRef("3"), ReplacementMinorVersion: strRef("17")},
		{Alias: postmarketOSDistro, Version: "22.06", ReplacementName: strRef("alpine"), ReplacementMajorVersion: strRef("3"), ReplacementMinorVersion: strRef("16")},
		{Alias: postmarketOSDistro, Version: "21.12", ReplacementName: strRef("alpine"), ReplacementMajorVersion: strRef("3"), ReplacementMinorVersion: strRef("15")},
		{Alias: postmarketOSDistro, Version: "21.06", ReplacementName: strRef("alpine"), ReplacementMajorVersion: strRef("3"), ReplacementMinorVersion: strRef("14")},
		{Alias: postmarketOSDistro, Version: "21.03", ReplacementName: strRef("alpine"), ReplacementMajorVersion: strRef("3"), ReplacementMinorVersion: strRef("13")},
		{Alias: postmarketOSDistro, Version: "20.05", ReplacementName: strRef("alpine"), ReplacementMajorVersion: strRef("3"), ReplacementMinorVersion: strRef("12")},

		// If no version is specified, map generally to alpine which has same behaviour as today where it matches against all possible
		// alpine releases, otherwise we will get no matches.
		// NOTE: We have to use a hack here with VersionPattern matching empty string because setting Version to "" with no other
		// primary key properties set breaks matching against the above release mappings
		{Alias: postmarketOSDistro, VersionPattern: "^$", ReplacementName: strRef("alpine")},
	}
}

const (
	rapidfortAlpineDistro = "rapidfort-alpine"
	rapidfortDebianDistro = "rapidfort-debian"
	rapidfortUbuntuDistro = "rapidfort-ubuntu"

	apkEcosystem    = string(pkg.ApkPkg)
	debEcosystem    = string(pkg.DebPkg)
	rpmEcosystem    = string(pkg.RpmPkg)
	npmEcosystem    = string(pkg.NpmPkg)
	pythonEcosystem = string(pkg.PythonPkg)
	javaEcosystem   = string(pkg.JavaPkg)

	highPriority    = 10
	higherPriority  = 20
	highestPriority = 30

	// `rfubu` appears on debian rebuilds too; `~` is dpkg's pre-release marker (e.g. `1.2-4rfdebian~rf.1`)
	rapidfortDpkgRebuildMarker = `.*(?:rfubu|rfdeb).*|.*[.+~-]rf(?:[._].*)?`

	rapidfortRPMRebuildMarker = `.*\.rf(?:[._~-].*)?`

	// lazy wildcard so the group binds the first dist tag (`1.2-3.fc31.fc43` -> fc31)
	fedoraDistTag = `.*?\.fc(?P<fedora>\d+)(?:[._~-].*)?`

	// 6.1.11 introduced search rules; the rules seeded into a DB are those for clients from it on
	afterSearchRules = ">= 6.1.11"
)

// rapidfortRPMDistros are the RapidFort rpm distros, each with the dist tag of its own releases' builds
// (`.el9`, `.amzn2023`) and the releases the feed publishes; onboarding one, or a release, is an entry
// here.
var rapidfortRPMDistros = []struct {
	name, releaseTag string
	releases         []string
}{
	{name: "rapidfort-redhat", releaseTag: "el", releases: []string{"9", "10"}},
	{name: "rapidfort-rockylinux", releaseTag: "el", releases: []string{"8", "9", "10"}},
	{name: "rapidfort-almalinux", releaseTag: "el", releases: []string{"8", "9", "10"}},
	{name: "rapidfort-oraclelinux", releaseTag: "el", releases: []string{"9", "10"}},
	{name: "rapidfort-amazonlinux", releaseTag: "amzn", releases: []string{"2023"}},
}

// rapidfortAlpineReleases are the rapidfort-alpine releases the feed publishes
var rapidfortAlpineReleases = []string{"3.20", "3.21", "3.22", "3.23", "3.24"}

// publishedReleases matches the distro version of one of releases, or of a point release of one (`9.7`).
// A rule is limited to the releases the feed publishes: any other falls back to its base distro (see
// vulnerabilityProvider.resolveDistros), whose searches a drop rule must not drop, and a rule's own search
// does not fall back, so a rerouted search would find nothing.
func publishedReleases(releases []string) string {
	quoted := make([]string, len(releases))
	for i, r := range releases {
		quoted[i] = regexp.QuoteMeta(r)
	}
	return fmt.Sprintf(`(?:%s)(?:\..*)?`, strings.Join(quoted, "|"))
}

// rapidfortRPMRules route each rpm to the release stream its version names: the channel-less rows hold
// the image release's own builds, and every other stream (a RapidFort rebuild, a Fedora build, a build
// for another release) is a channel.
//
// RapidFort keys its rpm data by binary package, so on a published release the searches of a package's
// upstream (source rpm) are dropped: they would match a sibling binary's records. The routing rules
// exclude those searches too, as a rule's search is not dropped with the search it rewrites.
func rapidfortRPMRules(applicable string) []SearchRule {
	var rules []SearchRule
	for _, d := range rapidfortRPMDistros {
		published := publishedReleases(d.releases)
		releaseTagged := fmt.Sprintf(`.*?\.%s(?P<release>\d+)(?:[._~-].*)?`, d.releaseTag)
		rules = append(rules,
			SearchRule{Action: SearchRuleDrop, ApplicableClientDBSchemas: applicable, MatchDistroName: d.name,
				MatchDistroVersion: published, MatchEcosystem: rpmEcosystem, MatchArchitecture: architecture.ArchSource},

			SearchRule{Action: SearchRuleReplace, ApplicableClientDBSchemas: applicable, MatchDistroName: d.name,
				MatchDistroVersion: published, MatchEcosystem: rpmEcosystem, MatchPackageVersion: rapidfortRPMRebuildMarker, ExcludeArchitecture: architecture.ArchSource,
				ReplacementChannel: new("rf"), Priority: highestPriority},

			// a rebuild of a Fedora build (`1.2-3.fc43.rf`) is in the rf stream alone
			SearchRule{Action: SearchRuleReplace, ApplicableClientDBSchemas: applicable, MatchDistroName: d.name,
				MatchDistroVersion: published, MatchEcosystem: rpmEcosystem, MatchPackageVersion: fedoraDistTag, ExcludePackageVersion: rapidfortRPMRebuildMarker,
				ExcludeArchitecture: architecture.ArchSource, ReplacementChannel: new("fc${fedora}"), Priority: higherPriority},

			// the image release's own builds are channel-less, so this adds a search: of no rows for those, and
			// of that release's channel for a build for another release (an el9 build in a RHEL 10 image),
			// whose records then outrank the channel-less ones
			SearchRule{Action: SearchRuleAdd, ApplicableClientDBSchemas: applicable, MatchDistroName: d.name,
				MatchDistroVersion: published, MatchEcosystem: rpmEcosystem, MatchPackageVersion: releaseTagged, ExcludePackageVersion: rapidfortRPMRebuildMarker,
				ExcludeArchitecture: architecture.ArchSource, ReplacementChannel: new(d.releaseTag + "${release}"), Priority: higherPriority},

			// rf- name fallback for a version naming no stream: neither the release's nor a Fedora dist tag, nor
			// a rebuild's
			SearchRule{Action: SearchRuleReplace, ApplicableClientDBSchemas: applicable, MatchDistroName: d.name,
				MatchDistroVersion: published, MatchEcosystem: rpmEcosystem, MatchPackageName: `rf-.*`, ExcludePackageVersion: fmt.Sprintf(`.*\.(?:%s\d+|fc\d+|rf)(?:[._~-].*)?`, d.releaseTag),
				ExcludeArchitecture: architecture.ArchSource, ReplacementChannel: new("rf"), Priority: highPriority},
		)
	}
	return rules
}

// rootioDistros are the OSes Root IO publishes a release of, each with the package type of its packages
// and the version of an upstream-named Root IO build of one
var rootioDistros = []struct {
	name, ecosystem, rootioVersion string
}{
	// a five-digit apk revision (r<upstream pkgrel><4-digit build counter>, e.g. `-r20074` on upstream
	// r2) is a Root IO build: Alpine's own rarely pass two digits
	{name: "alpine", ecosystem: apkEcosystem, rootioVersion: `.*-r\d{5,}`},
	{name: "debian", ecosystem: debEcosystem, rootioVersion: `.*\.root\.io\..*`},
	{name: "ubuntu", ecosystem: debEcosystem, rootioVersion: `.*\.root\.io\..*`},
}

// rootioSearchRules route Root IO packages to Root IO's records and to their upstreams' records. Root IO
// publishes only unaffected records (NAKs), keyed under the prefixed names it ships its packages under
// (`rootio-libssl3`, `@rootio/semver`, `@rootio/babel__core`, `rootio-requests`,
// `io.root.org.springframework:spring-core`): an OS package's in Root IO's release of the upstream OS
// (`rootio-alpine`, `rootio-debian`, `rootio-ubuntu`, at the upstream's version), and a language
// package's in Root IO's ecosystem for its package type (`rootio:python`). No package's own search reads
// either. Root IO ships its builds under two naming models, often in one image:
//
//   - prefixed (`rootio-libssl3`): its name is searched in Root IO's OS or ecosystem, for its NAKs, and
//     its upstream name, and its upstream-named CPEs, are searched for the upstream's disclosures. Those
//     rank with the package's own records (priority 0), and are found indirectly (by another name), so
//     the NAKs deny them. An OS package's searches replace its own, which would find nothing; a language
//     package's are added to it, as a package of another publisher can carry the prefix.
//   - upstream-named with a Root IO version (`libssl3@3.1.8-r00073`, `libgcrypt20@1.10.1-3.root.io.2`):
//     a rule adds a search of the prefixed name in Root IO's OS or ecosystem.
//
// Root IO's records are searched above the package's own (priority 10), so a NAK they hold denies the
// upstream's disclosures. Only a Root IO package is routed to them, so a NAK never applies to any other
// package. The name rules skip CPE searches, which state no name: the CPE rules rewrite those.
//
//nolint:funlen
func rootioSearchRules(applicable string) []SearchRule {
	const (
		// a CPE search has a CPE product; a name search has none
		anyCPEProduct = `.+`

		// Root IO's ecosystem for the searched language package type
		rootioEcosystem = "rootio:${ecosystem}"
	)

	// the upstream name of a prefixed language package, searched beside it
	upstreamName := func(ecosystem, prefixed, exclude, upstream string) SearchRule {
		return SearchRule{Action: SearchRuleAdd, ApplicableClientDBSchemas: applicable, MatchEcosystem: ecosystem,
			MatchPackageName: prefixed, ExcludePackageName: exclude, ExcludeCPEProduct: anyCPEProduct,
			ReplacementPackageName: upstream}
	}

	// the records of a Root IO language package, searched by its prefixed name (rootioName, or its own
	// when empty) in Root IO's ecosystem beside its own search, and ranked above it
	rootioRecords := func(ecosystem, name, exclude, rootioVersion, rootioName string) SearchRule {
		return SearchRule{Action: SearchRuleAdd, ApplicableClientDBSchemas: applicable, MatchEcosystem: ecosystem,
			MatchPackageName: name, ExcludePackageName: exclude, MatchPackageVersion: rootioVersion,
			ExcludeCPEProduct: anyCPEProduct, ReplacementPackageName: rootioName, ReplacementEcosystem: rootioEcosystem,
			Priority: highPriority}
	}

	// the upstream-named CPE of a prefixed CPE, as syft generates it for the upstream name, searched
	// beside it
	upstreamCPE := func(ecosystem, vendor, product, exclude, upstreamVendor, upstreamProduct string) SearchRule {
		return SearchRule{Action: SearchRuleAdd, ApplicableClientDBSchemas: applicable, MatchEcosystem: ecosystem,
			MatchCPEVendor: vendor, MatchCPEProduct: product, ExcludeCPEProduct: exclude,
			ReplacementCPEVendor: upstreamVendor, ReplacementCPEProduct: upstreamProduct}
	}

	const (
		// `rootio-` or `rootio_` at the start or after a separator (`python-rootio-requests` ->
		// `python-requests`)
		cpeVendor  = `(?P<vendor_head>(?:.*[-_])?)rootio[-_](?P<vendor>.+)`
		cpeProduct = `(?P<product_head>(?:.*[-_])?)rootio[-_](?P<product>.+)`

		// `@rootio/babel__core` is the scoped `@babel/core`
		npmScoped = `@rootio/.+?__.+`
	)

	rules := []SearchRule{
		// prefixed language packages
		rootioRecords(pythonEcosystem, `rootio[-_].+`, "", "", ""),
		rootioRecords(npmEcosystem, `@rootio/.+|rootio-.+`, "", "", ""),
		rootioRecords(javaEcosystem, `io\.root\..+`, "", "", ""),

		upstreamName(pythonEcosystem, `rootio[-_](?P<upstream>.+)`, "", "${upstream}"),
		upstreamName(npmEcosystem, `rootio[-_](?P<upstream>.+)`, "", "${upstream}"),
		upstreamName(npmEcosystem, `@rootio/(?P<scope>.+?)__(?P<upstream>.+)`, "", "@${scope}/${upstream}"),
		upstreamName(npmEcosystem, `@rootio/(?P<upstream>.+)`, npmScoped, "${upstream}"),
		upstreamName(javaEcosystem, `io\.root\.(?P<upstream>.+)`, "", "${upstream}"),

		// upstream-named language packages, by their Root IO versions
		rootioRecords(pythonEcosystem, `.+`, `rootio[-_].*`, `.*\+root\.io\..*`, "rootio-${package_name}"),
		rootioRecords(npmEcosystem, `@(?P<scope>[^/]+)/(?P<upstream>.+)`, `@rootio/.*`, `.*-root\.io\..*`, "@rootio/${scope}__${upstream}"),
		rootioRecords(npmEcosystem, `[^@].*`, `rootio-.*`, `.*-root\.io\..*`, "@rootio/${package_name}"),

		upstreamCPE(npmEcosystem, `@rootio/(?P<vendor_scope>.+?)__(?P<vendor>.+)`, `@rootio/(?P<product_scope>.+?)__(?P<product>.+)`, "",
			"@${vendor_scope}/${vendor}", "@${product_scope}/${product}"),
		upstreamCPE(npmEcosystem, `@rootio/(?P<vendor>.+)`, `@rootio/(?P<product>.+)`, npmScoped, "${vendor}", "${product}"),
	}
	for _, ecosystem := range []string{apkEcosystem, debEcosystem, pythonEcosystem, npmEcosystem} {
		rules = append(rules, upstreamCPE(ecosystem, cpeVendor, cpeProduct, "", "${vendor_head}${vendor}", "${product_head}${product}"))
	}

	// a prefixed OS package is searched by its upstream name, in place of its own search
	for _, ecosystem := range []string{apkEcosystem, debEcosystem} {
		rules = append(rules, SearchRule{Action: SearchRuleReplace, ApplicableClientDBSchemas: applicable,
			MatchEcosystem: ecosystem, MatchPackageName: `rootio-(?P<upstream>.+)`, ExcludeCPEProduct: anyCPEProduct,
			ReplacementPackageName: "${upstream}"})
	}

	for _, d := range rootioDistros {
		rootioOS := "rootio-" + d.name
		rules = append(rules,
			// a prefixed package is searched in Root IO's OS, in place of its own search
			SearchRule{Action: SearchRuleReplace, ApplicableClientDBSchemas: applicable, MatchDistroName: d.name,
				MatchEcosystem: d.ecosystem, MatchPackageName: `rootio-.+`, ExcludeCPEProduct: anyCPEProduct,
				ReplacementDistroName: new(rootioOS), Priority: highPriority},

			// an upstream-named build is searched by its prefixed name in Root IO's OS, beside its own search
			SearchRule{Action: SearchRuleAdd, ApplicableClientDBSchemas: applicable, MatchDistroName: d.name,
				MatchEcosystem: d.ecosystem, MatchPackageName: `.+`, ExcludePackageName: `rootio-.*`,
				MatchPackageVersion: d.rootioVersion, ExcludeCPEProduct: anyCPEProduct,
				ReplacementPackageName: "rootio-${package_name}", ReplacementDistroName: new(rootioOS), Priority: highPriority},
		)
	}
	return rules
}

// KnownSearchRules are the search rules seeded into a newly built DB. A client applies them itself only
// to a DB from 6.1.11 on whose table is missing or unreadable; a DB with the table is authoritative,
// even when it has no rules, and an older DB gets none. Patterns are anchored, so partial matches need an explicit
// `.*`.
func KnownSearchRules() []SearchRule {
	return slices.Concat(rapidfortRPMRules(afterSearchRules), rootioSearchRules(afterSearchRules), []SearchRule{
		// no rf- name rule for dpkg: rf- names appear in both streams
		{Action: SearchRuleReplace, ApplicableClientDBSchemas: afterSearchRules, MatchDistroName: rapidfortUbuntuDistro,
			MatchEcosystem: debEcosystem, MatchPackageVersion: rapidfortDpkgRebuildMarker, ReplacementChannel: new("rf"), Priority: highestPriority},
		{Action: SearchRuleReplace, ApplicableClientDBSchemas: afterSearchRules, MatchDistroName: rapidfortDebianDistro,
			MatchEcosystem: debEcosystem, MatchPackageVersion: rapidfortDpkgRebuildMarker, ReplacementChannel: new("rf"), Priority: highestPriority},

		// rapidfort-alpine data is complete, so its packages are not searched by CPE
		{Action: SearchRuleDrop, ApplicableClientDBSchemas: afterSearchRules, MatchDistroName: rapidfortAlpineDistro,
			MatchDistroVersion: publishedReleases(rapidfortAlpineReleases), MatchEcosystem: apkEcosystem, MatchCPEProduct: `.*`},
	})
}

func KnownPackageSpecifierOverrides() []PackageSpecifierOverride {
	// when matching packages, grype will always attempt to do so based off of the package type which means
	// that any request must be in terms of the package type (relative to syft).

	ret := []PackageSpecifierOverride{
		// map all known language ecosystems to their respective syft package types
		{Ecosystem: pkg.Dart.String(), ReplacementEcosystem: ptr(string(pkg.DartPubPkg))},
		{Ecosystem: pkg.Dotnet.String(), ReplacementEcosystem: ptr(string(pkg.DotnetPkg))},
		{Ecosystem: pkg.Elixir.String(), ReplacementEcosystem: ptr(string(pkg.HexPkg))},
		{Ecosystem: pkg.Erlang.String(), ReplacementEcosystem: ptr(string(pkg.HexPkg))},      // Erlang packages use hex.pm, same as Elixir
		{Ecosystem: string(pkg.ErlangOTPPkg), ReplacementEcosystem: ptr(string(pkg.HexPkg))}, // remap erlang-otp to hex for GHSA matching
		{Ecosystem: pkg.Go.String(), ReplacementEcosystem: ptr(string(pkg.GoModulePkg))},
		{Ecosystem: pkg.Haskell.String(), ReplacementEcosystem: ptr(string(pkg.HackagePkg))},
		{Ecosystem: pkg.Java.String(), ReplacementEcosystem: ptr(string(pkg.JavaPkg))},
		{Ecosystem: pkg.JavaScript.String(), ReplacementEcosystem: ptr(string(pkg.NpmPkg))},
		{Ecosystem: pkg.Lua.String(), ReplacementEcosystem: ptr(string(pkg.LuaRocksPkg))},
		{Ecosystem: pkg.OCaml.String(), ReplacementEcosystem: ptr(string(pkg.OpamPkg))},
		{Ecosystem: pkg.PHP.String(), ReplacementEcosystem: ptr(string(pkg.PhpComposerPkg))},
		{Ecosystem: pkg.Python.String(), ReplacementEcosystem: ptr(string(pkg.PythonPkg))},
		{Ecosystem: pkg.R.String(), ReplacementEcosystem: ptr(string(pkg.Rpkg))},
		{Ecosystem: pkg.Ruby.String(), ReplacementEcosystem: ptr(string(pkg.GemPkg))},
		{Ecosystem: pkg.Rust.String(), ReplacementEcosystem: ptr(string(pkg.RustPkg))},
		{Ecosystem: pkg.Swift.String(), ReplacementEcosystem: ptr(string(pkg.SwiftPkg))},
		{Ecosystem: pkg.Swipl.String(), ReplacementEcosystem: ptr(string(pkg.SwiplPackPkg))},

		// jenkins plugins are a special case since they are always considered to be within the java ecosystem
		{Ecosystem: string(pkg.JenkinsPluginPkg), ReplacementEcosystem: ptr(string(pkg.JavaPkg))},

		// legacy cases
		{Ecosystem: "pecl", ReplacementEcosystem: ptr(string(pkg.PhpPeclPkg))},
		{Ecosystem: "kb", ReplacementEcosystem: ptr(string(pkg.KbPkg))},
		{Ecosystem: "dpkg", ReplacementEcosystem: ptr(string(pkg.DebPkg))},
		{Ecosystem: "apkg", ReplacementEcosystem: ptr(string(pkg.ApkPkg))},

		// Common aliases
		{Ecosystem: "pacman", ReplacementEcosystem: ptr(string(pkg.AlpmPkg))},
	}

	// remap package URL types to syft package types
	for _, t := range pkg.AllPkgs {
		// these types should never be mapped to
		// jenkins plugin: java-archive supersedes this
		// github action workflow: github-action supersedes this
		switch t {
		case pkg.JenkinsPluginPkg, pkg.GithubActionWorkflowPkg:
			continue
		}

		purlType := t.PackageURLType()
		if purlType == "" || purlType == string(t) || strings.HasPrefix(purlType, "generic") {
			continue
		}

		ret = append(ret, PackageSpecifierOverride{
			Ecosystem:            purlType,
			ReplacementEcosystem: ptr(string(t)),
		})
	}
	return ret
}

// KnownArchitectureAliases is the default arch alias table seeded into the DB at build time.
// It is sourced from architecture.DefaultAliases so the build-time seed and the provider's
// fallback (used by clients whose DB predates this table) can never drift apart.
func KnownArchitectureAliases() []ArchitectureAlias {
	defaults := architecture.DefaultAliases()

	aliases := make([]string, 0, len(defaults))
	for alias := range defaults {
		aliases = append(aliases, alias)
	}
	sort.Strings(aliases) // deterministic seed order

	ret := make([]ArchitectureAlias, 0, len(defaults))
	for _, alias := range aliases {
		ret = append(ret, ArchitectureAlias{Alias: alias, Canonical: defaults[alias]})
	}
	return ret
}

func ptr[T any](v T) *T {
	return &v
}
