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
		// DHI records are published per release number and never carry a codename, but DHI Debian images
		// report the Debian codename (e.g. VERSION_CODENAME=trixie), so ignore it. DHI is not rolling: the
		// release number must be kept, as records for one release never apply to another.
		{Alias: "dhi", ReplacementLabelVersion: strRef("")},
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
	goEcosystem     = string(pkg.GoModulePkg)
	gemEcosystem    = string(pkg.GemPkg)
	phpEcosystem    = string(pkg.PhpComposerPkg)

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

// rootioSearchRules search Root IO (now Aikido) builds, which have no data of their own, by upstream name:
// `rootio-x`, `rootio_x`, `@rootio/x`, `@rootio/scope__x` (`@scope/x`) and `io.root.group:x`.
func rootioSearchRules() []SearchRule {
	// name rules skip CPE searches
	const anyCPEProduct = `.+`

	upstreamName := func(action SearchRuleAction, ecosystem, prefixed, exclude, upstream string) SearchRule {
		return SearchRule{Action: action, MatchEcosystem: ecosystem, MatchPackageName: prefixed,
			ExcludePackageName: exclude, ExcludeCPEProduct: anyCPEProduct, ReplacementPackageName: upstream}
	}

	const npmScoped = `@rootio/(?P<scope>.+?)__(?P<upstream>.+)`

	rules := []SearchRule{
		upstreamName(SearchRuleAdd, pythonEcosystem, `rootio[-_](?P<upstream>.+)`, "", "${upstream}"),
		upstreamName(SearchRuleAdd, npmEcosystem, npmScoped, "", "@${scope}/${upstream}"),
		upstreamName(SearchRuleAdd, npmEcosystem, `(?:@rootio/|rootio-)(?P<upstream>.+)`, npmScoped, "${upstream}"),
		upstreamName(SearchRuleAdd, javaEcosystem, `io\.root\.(?P<upstream>.+)`, "", "${upstream}"),
	}
	for _, ecosystem := range []string{apkEcosystem, debEcosystem} {
		rules = append(rules,
			upstreamName(SearchRuleReplace, ecosystem, `rootio-(?P<upstream>.+)`, "", "${upstream}"),
			SearchRule{Action: SearchRuleAdd, MatchEcosystem: ecosystem,
				MatchCPEVendor: `rootio[-_](?P<vendor>.+)`, MatchCPEProduct: `rootio[-_](?P<product>.+)`,
				ReplacementCPEVendor: "${vendor}", ReplacementCPEProduct: "${product}"},
		)
	}
	return rules
}

// SealEcosystem is the ecosystem Seal Security's records of packages of type t are stored under: the type
// with a `-seal` suffix (e.g. `python-seal`), which only the searches of sealSearchRules read.
func SealEcosystem(t pkg.Type) string {
	return string(t) + "-seal"
}

// sealSearchRules search a Seal Security build of a language package (a sealed package) by Seal's records
// alone, in place of the upstream records: Seal states which of its builds each vulnerability affects, and
// a build an upstream advisory reports vulnerable may carry Seal's fix of it. A sealed package is renamed
// (`seal-x`, `@seal-security/x`, `sealsecurity.io/x`, `seal.spN.group:x`), or a PyPI, Maven or Packagist
// package that keeps the upstream name with a sealed version (`4.2.8+sp1`), which no other publisher's
// version has. Its
// CPE searches are dropped, as Seal's records stand in for the NVD's too.
//
// An upstream-named npm, Go, gem or NuGet package's sealed version (`3.1.8-sp1`) can be another
// publisher's version, so it is searched as any other: Seal's records of it are stored with the upstream
// records, and Seal's fixes deny the upstream records as unaffected records (see the osv transformer).
func sealSearchRules(applicable string) []SearchRule {
	const (
		anyCPEProduct = `.+`
		sealedPatch   = `sp\d+(?:p\d+)?` // a public (spN) or private (spNpM) sealed patch
	)
	sealed := []struct {
		ecosystem     string
		renamed       string // the name pattern of a renamed package; empty when Seal renames none
		sealedVersion string // the version pattern of an upstream-named package; empty when it is searched as any other
	}{
		{pythonEcosystem, `seal-.+`, `.*\+` + sealedPatch},
		{javaEcosystem, `seal\.sp\d.*`, `.*\+` + sealedPatch},
		{npmEcosystem, `@seal-security/.+`, ""},
		{goEcosystem, `sealsecurity\.io/.+`, ""},
		{gemEcosystem, `seal-.+`, ""},
		{phpEcosystem, "", `.*\+` + sealedPatch},
	}
	var rules []SearchRule
	for _, s := range sealed {
		var matches []SearchRule
		if s.renamed != "" {
			matches = append(matches, SearchRule{MatchEcosystem: s.ecosystem, MatchPackageName: s.renamed})
		}
		if s.sealedVersion != "" {
			// a renamed package with a sealed version is searched once, by the name rule
			matches = append(matches, SearchRule{MatchEcosystem: s.ecosystem, MatchPackageVersion: s.sealedVersion, ExcludePackageName: s.renamed})
		}
		for _, match := range matches {
			match.ApplicableClientDBSchemas = applicable
			replace, drop := match, match
			replace.Action, replace.ExcludeCPEProduct = SearchRuleReplace, anyCPEProduct
			replace.ReplacementEcosystem = SealEcosystem(pkg.Type(s.ecosystem))
			drop.Action, drop.MatchCPEProduct = SearchRuleDrop, anyCPEProduct
			rules = append(rules, replace, drop)
		}
	}
	return rules
}

// versionAgnosticSearchRules apply to any DB version, including those before 6.1.11, which lack the data
// other rules route to.
func versionAgnosticSearchRules() []SearchRule {
	return rootioSearchRules()
}

// KnownSearchRules are the search rules seeded into a newly built DB. A client applies them itself only
// to a DB from 6.1.11 on whose table is missing or unreadable; a DB with the table is authoritative,
// even when it has no rules, and an older DB gets only versionAgnosticSearchRules. Patterns are anchored,
// so partial matches need an explicit `.*`.
func KnownSearchRules() []SearchRule {
	return slices.Concat(versionAgnosticSearchRules(), rapidfortRPMRules(afterSearchRules), sealSearchRules(afterSearchRules), []SearchRule{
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
