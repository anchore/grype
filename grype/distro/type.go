package distro

import (
	"strings"

	"github.com/anchore/syft/syft/linux"
)

// Type represents the different Linux distribution options
type Type string

const (
	// represents the set of supported Linux Distributions

	Debian       Type = "debian"
	Ubuntu       Type = "ubuntu"
	RedHat       Type = "redhat"
	CentOS       Type = "centos"
	Fedora       Type = "fedora"
	Alpine       Type = "alpine"
	Busybox      Type = "busybox"
	AmazonLinux  Type = "amazonlinux"
	OracleLinux  Type = "oraclelinux"
	ArchLinux    Type = "archlinux"
	OpenSuseLeap Type = "opensuseleap"
	SLES         Type = "sles"
	Photon       Type = "photon"
	Echo         Type = "echo"
	Windows      Type = "windows"
	Mariner      Type = "mariner"
	Azure        Type = "azurelinux"
	RockyLinux   Type = "rockylinux"
	AlmaLinux    Type = "almalinux"
	Gentoo       Type = "gentoo"
	Wolfi        Type = "wolfi"
	Chainguard   Type = "chainguard"
	MinimOS      Type = "minimos"
	Raspbian     Type = "raspbian"
	Scientific   Type = "scientific"
	SecureOS     Type = "secureos"
	PostmarketOS Type = "postmarketos"
	Hummingbird  Type = "hummingbird"
	DHI          Type = "dhi"

	// RapidFort types are never read from /etc/os-release; they are applied by an Identifier
	RapidFortUbuntu      Type = "rapidfort-ubuntu"
	RapidFortAlpine      Type = "rapidfort-alpine"
	RapidFortDebian      Type = "rapidfort-debian"
	RapidFortRedHat      Type = "rapidfort-redhat"
	RapidFortRockyLinux  Type = "rapidfort-rockylinux"
	RapidFortAlmaLinux   Type = "rapidfort-almalinux"
	RapidFortOracleLinux Type = "rapidfort-oraclelinux"
	RapidFortAmazonLinux Type = "rapidfort-amazonlinux"
)

// All contains all Linux distribution options
var All = []Type{
	Debian,
	Ubuntu,
	RedHat,
	CentOS,
	Fedora,
	Alpine,
	Busybox,
	AmazonLinux,
	OracleLinux,
	ArchLinux,
	OpenSuseLeap,
	SLES,
	Photon,
	Echo,
	Windows,
	Mariner,
	Azure,
	RockyLinux,
	AlmaLinux,
	Gentoo,
	Wolfi,
	Chainguard,
	MinimOS,
	Raspbian,
	Scientific,
	SecureOS,
	PostmarketOS,
	Hummingbird,
	DHI,
	RapidFortUbuntu,
	RapidFortAlpine,
	RapidFortDebian,
	RapidFortRedHat,
	RapidFortRockyLinux,
	RapidFortAlmaLinux,
	RapidFortOracleLinux,
	RapidFortAmazonLinux,
}

// rhelOSReleaseID is the /etc/os-release ID for Red Hat Enterprise Linux (the Type is "redhat")
const rhelOSReleaseID = "rhel"

// IDMapping maps a distro ID from the /etc/os-release (e.g. like "ubuntu") to a Distro type.
var IDMapping = map[string]Type{
	"debian":        Debian,
	string(Ubuntu):  Ubuntu,
	rhelOSReleaseID: RedHat,
	"centos":        CentOS,
	"fedora":        Fedora,
	"alpine":        Alpine,
	"busybox":       Busybox,
	"amzn":          AmazonLinux,
	"ol":            OracleLinux,
	"arch":          ArchLinux,
	"opensuse-leap": OpenSuseLeap,
	"sles":          SLES,
	"photon":        Photon,
	"echo":          Echo,
	"mariner":       Mariner,
	"azurelinux":    Azure,
	"rocky":         RockyLinux,
	"almalinux":     AlmaLinux,
	"gentoo":        Gentoo,
	"wolfi":         Wolfi,
	"chainguard":    Chainguard,
	"minimos":       MinimOS,
	"raspbian":      Raspbian,
	"scientific":    Scientific,
	"secureos":      SecureOS,
	"postmarketos":  PostmarketOS,
	"hummingbird":   Hummingbird,
	"dhi":           DHI,

	"rapidfort-ubuntu":      RapidFortUbuntu,
	"rapidfort-alpine":      RapidFortAlpine,
	"rapidfort-debian":      RapidFortDebian,
	"rapidfort-redhat":      RapidFortRedHat,
	"rapidfort-rockylinux":  RapidFortRockyLinux,
	"rapidfort-almalinux":   RapidFortAlmaLinux,
	"rapidfort-oraclelinux": RapidFortOracleLinux,
	"rapidfort-amazonlinux": RapidFortAmazonLinux,
}

// TypeFromID returns the Type for an os-release ID (e.g. "ubuntu"), or the raw ID as a Type when unknown.
func TypeFromID(id string) Type {
	if t, ok := IDMapping[id]; ok {
		return t
	}
	return Type(id)
}

// aliasTypes maps common aliases to their corresponding Type.
var aliasTypes = map[string]Type{
	"Alpine Linux":     Alpine, // needed for CPE matching (see #2039)
	"windows":          Windows,
	"scientific linux": Scientific, // Scientific linux prior to v7 didn't have an os-release file and syft raises up "scientific linux" as the release id as parsed from /etc/redhat-release
}

// releaseScopedTypes are distributions whose vulnerability data is published per release and never
// applies to another release of the same major version, so version fallback during matching must be
// disabled for them (for example DHI 3.25 must not match records published for DHI 3.24).
var releaseScopedTypes = map[Type]struct{}{
	DHI: {},
}

var typeToIDMapping = map[Type]string{}

func init() {
	for id, t := range IDMapping {
		if _, ok := typeToIDMapping[t]; ok {
			panic("duplicate Type found for ID: " + id + " with Type: " + string(t))
		}
		typeToIDMapping[t] = id
	}
}

func lookupKnownType(v string) (Type, bool) {
	if t, ok := IDMapping[v]; ok {
		return t, true
	}

	if t, ok := aliasTypes[v]; ok {
		return t, true
	}

	if lower := strings.ToLower(strings.TrimSpace(v)); lower != v {
		if t, ok := IDMapping[lower]; ok {
			return t, true
		}

		if t, ok := aliasTypes[lower]; ok {
			return t, true
		}
	}

	return "", false
}

func TypeFromRelease(release linux.Release) Type {
	// first try the release ID
	if t, ok := lookupKnownType(release.ID); ok {
		return t
	}

	// use ID_LIKE as a backup
	for _, l := range release.IDLike {
		if t, ok := lookupKnownType(l); ok {
			return t
		}
	}

	// then try the release name as a fallback
	if t, ok := lookupKnownType(release.Name); ok {
		return t
	}

	// preserve unrecognized non-empty release identifiers rather than dropping them
	// to an empty type (consistent with NewFromNameVersion)
	if id := strings.TrimSpace(release.ID); id != "" {
		return Type(id)
	}

	for _, l := range release.IDLike {
		if like := strings.TrimSpace(l); like != "" {
			return Type(like)
		}
	}

	if name := strings.TrimSpace(release.Name); name != "" {
		return Type(name)
	}

	return ""
}

// IsReleaseScoped reports whether vulnerability records for this distribution apply only to the exact
// release they were published for.
func (t Type) IsReleaseScoped() bool {
	_, ok := releaseScopedTypes[t]
	return ok
}

// String returns the string representation of the given Linux distribution.
func (t Type) String() string {
	return string(t)
}
