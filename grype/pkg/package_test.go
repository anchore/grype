package pkg

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cpe"
	"github.com/anchore/syft/syft/file"
	syftFile "github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/linux"
	syftPkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/testutil"
)

func TestNew(t *testing.T) {
	tests := []struct {
		name      string
		syftPkg   syftPkg.Package
		metadata  any
		upstreams []UpstreamPackage
		arch      string
	}{
		{
			name: "alpm package with source info",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.AlpmDBEntry{
					BasePackage:  "base-pkg-info",
					Package:      "pkg-info",
					Version:      "version-info",
					Architecture: "arch-info",
					Files: []syftPkg.AlpmFileRecord{{
						Path: "/this/path/exists",
					}},
				},
			},
			arch: "arch-info",
		},
		{
			name: "dpkg with source info",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.DpkgDBEntry{
					Package:       "pkg-info",
					Source:        "src-info",
					Version:       "version-info",
					SourceVersion: "src-version-info",
					Architecture:  "arch-info",
					Maintainer:    "maintainer-info",
					InstalledSize: 10,
					Files: []syftPkg.DpkgFileRecord{
						{
							Path: "path-info",
							Digest: &file.Digest{
								Algorithm: "algo-info",
								Value:     "digest-info",
							},
							IsConfigFile: true,
						},
					},
				},
			},
			upstreams: []UpstreamPackage{
				{
					Name:    "src-info",
					Version: "src-version-info",
				},
			},
			arch: "arch-info",
		},
		{
			name: "dpkg archive with source info",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.DpkgArchiveEntry{
					Package:       "pkg-info",
					Source:        "src-info",
					Version:       "version-info",
					SourceVersion: "src-version-info",
					Architecture:  "arch-info",
					Maintainer:    "maintainer-info",
					InstalledSize: 10,
					Files: []syftPkg.DpkgFileRecord{
						{
							Path: "path-info",
							Digest: &file.Digest{
								Algorithm: "algo-info",
								Value:     "digest-info",
							},
							IsConfigFile: true,
						},
					},
				},
			},
			upstreams: []UpstreamPackage{
				{
					Name:    "src-info",
					Version: "src-version-info",
				},
			},
			arch: "arch-info",
		},
		{
			name: "rpm archive with source info",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.RpmArchive{
					Name:      "name-info",
					Version:   "version-info",
					Epoch:     intRef(30),
					Arch:      "arch-info",
					Release:   "release-info",
					SourceRpm: "sqlite-3.26.0-6.el8.src.rpm",
					Size:      40,
					Vendor:    "vendor-info",
					Files: []syftPkg.RpmFileRecord{
						{
							Path: "path-info",
							Mode: 20,
							Size: 10,
							Digest: file.Digest{
								Algorithm: "algo-info",
								Value:     "digest-info",
							},
							UserName:  "user-info",
							GroupName: "group-info",
							Flags:     "flag-info",
						},
					},
				},
			},
			metadata: RpmMetadata{
				Epoch: intRef(30),
			},
			upstreams: []UpstreamPackage{
				{
					Name:    "sqlite",
					Version: "3.26.0-6.el8",
				},
			},
			arch: "arch-info",
		},
		{
			name: "rpm db entry with source info",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.RpmDBEntry{
					Name:      "name-info",
					Version:   "version-info",
					Epoch:     intRef(30),
					Arch:      "arch-info",
					Release:   "release-info",
					SourceRpm: "sqlite-3.26.0-6.el8.src.rpm",
					Size:      40,
					Vendor:    "vendor-info",
					Files: []syftPkg.RpmFileRecord{
						{
							Path: "path-info",
							Mode: 20,
							Size: 10,
							Digest: file.Digest{
								Algorithm: "algo-info",
								Value:     "digest-info",
							},
							UserName:  "user-info",
							GroupName: "group-info",
							Flags:     "flag-info",
						},
					},
				},
			},
			metadata: RpmMetadata{
				Epoch: intRef(30),
			},
			upstreams: []UpstreamPackage{
				{
					Name:    "sqlite",
					Version: "3.26.0-6.el8",
				},
			},
			arch: "arch-info",
		},
		{
			name: "rpm archive with source info that matches the package info",
			syftPkg: syftPkg.Package{
				Name: "sqlite",
				Metadata: syftPkg.RpmArchive{
					SourceRpm: "sqlite-3.26.0-6.el8.src.rpm",
				},
			},
			// a source sharing the package name is still an upstream (searched as "src"); neither
			// epoch nor modularity is set, so metadata is nil, not an empty struct.
			upstreams: []UpstreamPackage{
				{
					Name:    "sqlite",
					Version: "3.26.0-6.el8",
				},
			},
		},
		{
			name: "rpm archive with modularity label",
			syftPkg: syftPkg.Package{
				Name: "sqlite",
				Metadata: syftPkg.RpmArchive{
					SourceRpm:       "sqlite-3.26.0-6.el8.src.rpm",
					ModularityLabel: strRef("abc:2"),
				},
			},
			metadata: RpmMetadata{ModularityLabel: strRef("abc:2")},
			upstreams: []UpstreamPackage{
				{
					Name:    "sqlite",
					Version: "3.26.0-6.el8",
				},
			},
		},
		{
			name: "java pkg",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.JavaArchive{
					VirtualPath: "virtual-path-info",
					Manifest: &syftPkg.JavaManifest{
						Main: syftPkg.KeyValues{
							{
								Key:   "Name",
								Value: "main-section-name-info",
							},
						},
						Sections: []syftPkg.KeyValues{
							{
								{
									Key:   "named-section-key",
									Value: "named-section-value",
								},
							},
						},
					},
					PomProperties: &syftPkg.JavaPomProperties{
						Path:       "pom-path-info",
						Name:       "pom-name-info",
						GroupID:    "pom-group-ID-info",
						ArtifactID: "pom-artifact-ID-info",
						Version:    "pom-version-info",
						Extra: map[string]string{
							"extra-key": "extra-value",
						},
					},
					ArchiveDigests: []syftFile.Digest{{
						Algorithm: "sha1",
						Value:     "236e3bfdbdc6c86629237a74f0f11414adb4e211",
					}},
				},
			},
			metadata: JavaMetadata{
				VirtualPath:   "virtual-path-info",
				PomArtifactID: "pom-artifact-ID-info",
				PomGroupID:    "pom-group-ID-info",
				ManifestName:  "main-section-name-info",
				ArchiveDigests: []Digest{{
					Algorithm: "sha1",
					Value:     "236e3bfdbdc6c86629237a74f0f11414adb4e211",
				}},
			},
		},
		{
			name: "java pkg without pom properties and guessed purl group id",
			syftPkg: syftPkg.Package{
				Name:    "wire-runtime-jvm",
				Version: "5.1.0",
				PURL:    "pkg:maven/wire-runtime-jvm/wire-runtime-jvm@5.1.0",
				Metadata: syftPkg.JavaArchive{
					VirtualPath: "virtual-path-info",
					ArchiveDigests: []syftFile.Digest{{
						Algorithm: "sha1",
						Value:     "236e3bfdbdc6c86629237a74f0f11414adb4e211",
					}},
				},
			},
			// the PURL namespace repeats the artifact ID, which is how syft
			// marks a guessed group ID; without POM data it must not be
			// recorded as POM data,
			// otherwise the Maven SHA-1 search is skipped for this jar
			metadata: JavaMetadata{
				VirtualPath:   "virtual-path-info",
				PomArtifactID: "wire-runtime-jvm",
				PomGroupID:    "",
				ArchiveDigests: []Digest{{
					Algorithm: "sha1",
					Value:     "236e3bfdbdc6c86629237a74f0f11414adb4e211",
				}},
			},
		},
		{
			name: "java pkg without pom data and manifest derived purl group id",
			syftPkg: syftPkg.Package{
				Name:    "grpc-netty-shaded",
				Version: "1.81.0",
				PURL:    "pkg:maven/io.grpc.netty.shaded/grpc-netty-shaded@1.81.0",
				Metadata: syftPkg.JavaArchive{
					VirtualPath: "virtual-path-info",
					ArchiveDigests: []syftFile.Digest{{
						Algorithm: "sha1",
						Value:     "236e3bfdbdc6c86629237a74f0f11414adb4e211",
					}},
				},
			},
			// without pom.properties or pom.xml the PURL namespace comes
			// from the manifest and can be wrong (the real group here is
			// io.grpc); it must not be recorded as POM data, otherwise
			// the Maven SHA-1 search is skipped for this jar
			metadata: JavaMetadata{
				VirtualPath:   "virtual-path-info",
				PomArtifactID: "grpc-netty-shaded",
				PomGroupID:    "",
				ArchiveDigests: []Digest{{
					Algorithm: "sha1",
					Value:     "236e3bfdbdc6c86629237a74f0f11414adb4e211",
				}},
			},
		},
		{
			name: "java pkg without pom data or sha1 digest keeps purl group id",
			syftPkg: syftPkg.Package{
				Name:    "commons-lang3",
				Version: "3.14.0",
				PURL:    "pkg:maven/org.apache.commons/commons-lang3@3.14.0",
				Metadata: syftPkg.JavaArchive{
					VirtualPath: "virtual-path-info",
				},
			},
			// no SHA-1 digest means no Maven search could run, so the
			// derived group ID is kept (for example a bare PURL input)
			metadata: JavaMetadata{
				VirtualPath:   "virtual-path-info",
				PomArtifactID: "commons-lang3",
				PomGroupID:    "org.apache.commons",
			},
		},
		{
			name: "java pkg with pom project and no pom properties",
			syftPkg: syftPkg.Package{
				Name:    "commons-lang3",
				Version: "3.14.0",
				PURL:    "pkg:maven/org.apache.commons/commons-lang3@3.14.0",
				Metadata: syftPkg.JavaArchive{
					VirtualPath: "virtual-path-info",
					PomProject: &syftPkg.JavaPomProject{
						Path:       "META-INF/maven/org.apache.commons/commons-lang3/pom.xml",
						GroupID:    "org.apache.commons",
						ArtifactID: "commons-lang3",
						Version:    "3.14.0",
					},
				},
			},
			// pom.xml is real POM data, so the group ID is kept and no
			// Maven SHA-1 search is needed
			metadata: JavaMetadata{
				VirtualPath:   "virtual-path-info",
				PomArtifactID: "commons-lang3",
				PomGroupID:    "org.apache.commons",
			},
		},
		{
			name: "apk with source info",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.ApkDBEntry{
					Package:       "libcurl-tools",
					OriginPackage: "libcurl",
					Maintainer:    "somone",
					Version:       "1.2.3",
					Architecture:  "a",
					URL:           "a",
					Description:   "a",
					Size:          1,
					InstalledSize: 1,
				},
			},
			upstreams: []UpstreamPackage{
				{
					Name: "libcurl",
				},
			},
			arch: "a",
		},
		{
			name: "apk with no files",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.ApkDBEntry{
					Package:      "some-pkg",
					Version:      "1.0.0",
					Architecture: "amd64",
				},
			},
			// no files: metadata is nil (architecture is carried on the package)
			arch: "amd64",
		},
		// the below packages are those that have no metadata or upstream info to parse out
		{
			name: "bun-lock-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.BunLockEntry{},
			},
		},
		{
			name: "deno-lock-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.DenoLockEntry{},
			},
		},
		{
			name: "deno-remote-lock-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.DenoRemoteLockEntry{},
			},
		},
		{
			name: "npm-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.NpmPackage{
					Author:      "a",
					Homepage:    "a",
					Description: "a",
					URL:         "a",
				},
			},
		},
		{
			name: "python-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.PythonPackage{
					Name:                 "a",
					Version:              "a",
					Author:               "a",
					AuthorEmail:          "a",
					Platform:             "a",
					SitePackagesRootPath: "a",
				},
			},
		},
		{
			name: "gem-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.RubyGemspec{
					Name:     "a",
					Version:  "a",
					Homepage: "a",
				},
			},
		},
		{
			name: "kb-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.MicrosoftKbPatch{
					ProductID: "a",
					Kb:        "a",
				},
			},
		},
		{
			name: "rust-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.RustCargoLockEntry{
					Name:     "a",
					Version:  "a",
					Source:   "a",
					Checksum: "a",
				},
			},
		},
		{
			name: "github-actions-use-statement",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.GitHubActionsUseStatement{
					Value:   "a",
					Comment: "a",
				},
			},
		},
		{
			name: "golang-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.GolangBinaryBuildinfoEntry{
					BuildSettings:     syftPkg.KeyValues{},
					GoCompiledVersion: "1.0.0",
					Architecture:      "arm64",
					H1Digest:          "a",
					MainModule:        "myMainModule",
				},
			},
			metadata: GolangBinMetadata{
				BuildSettings:     syftPkg.KeyValues{},
				GoCompiledVersion: "1.0.0",
				Architecture:      "arm64",
				H1Digest:          "a",
				MainModule:        "myMainModule",
			},
			arch: "arm64",
		},
		{
			name: "golang-mod-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.GolangModuleEntry{
					H1Digest: "h1:as234NweNNTNWEtt13nwNENTt",
				},
			},
			metadata: GolangModMetadata{
				H1Digest: "h1:as234NweNNTNWEtt13nwNENTt",
			},
		},
		{
			name: "php-composer-lock-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.PhpComposerLockEntry{
					Name:    "a",
					Version: "a",
				},
			},
		},
		{
			name: "php-composer-installed-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.PhpComposerInstalledEntry{
					Name:    "a",
					Version: "a",
				},
			},
		},
		{
			name: "dart-publock-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.DartPubspecLockEntry{
					Name:    "a",
					Version: "a",
				},
			},
		},
		{
			name: "dart-pubspec-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.DartPubspec{
					Homepage:      "a",
					Repository:    "a",
					Documentation: "a",
					PublishTo:     "a",
					Environment: &syftPkg.DartPubspecEnvironment{
						SDK:     "a",
						Flutter: "a",
					},
					Platforms:         []string{"a"},
					IgnoredAdvisories: []string{"a"},
				},
			},
		},
		{
			name: "homebrew-formula-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.HomebrewFormula{
					Tap:         "a",
					Homepage:    "a",
					Description: "a",
				},
			},
		},
		{
			name: "dotnet-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.DotnetDepsEntry{
					Name:     "a",
					Version:  "a",
					Path:     "a",
					Sha512:   "a",
					HashPath: "a",
				},
			},
		},
		{
			name: "cpp conan-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.ConanfileEntry{
					Ref: "catch2/2.13.8",
				},
			},
		},
		{
			name: "cpp conan v1 lock metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.ConanV1LockEntry{
					Ref: "zlib/1.2.12",
					Options: syftPkg.KeyValues{
						{
							Key:   "fPIC",
							Value: "True",
						},
						{
							Key:   "shared",
							Value: "false",
						},
					},
					Path:    "all/conanfile.py",
					Context: "host",
				},
			},
		},
		{
			name: "cpp conan v2 lock metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.ConanV2LockEntry{
					Ref:       "zlib/1.2.12",
					PackageID: "some-id",
				},
			},
		},
		{
			name: "cocoapods cocoapods-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.CocoaPodfileLockEntry{
					Checksum: "123eere234",
				},
			},
		},
		{
			name: "portage-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.PortageEntry{
					InstalledSize: 1,
					Files:         []syftPkg.PortageFileRecord{},
				},
			},
		},
		{
			name: "hackage-stack-lock-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.HackageStackYamlLockEntry{
					PkgHash: "some-hash",
				},
			},
		},
		{
			name: "hackage-stack-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.HackageStackYamlEntry{
					PkgHash: "some-hash",
				},
			},
		},
		{
			name: "rebar-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.ErlangRebarLockEntry{
					Name:    "rebar",
					Version: "v0.1.1",
				},
			},
		},
		{
			name: "npm-package-lock-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.NpmPackageLockEntry{
					Resolved:  "resolved",
					Integrity: "sha1:ab7d8979989b7a98d97",
				},
			},
		},
		{
			name: "mix-lock-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.ElixirMixLockEntry{
					Name:    "mix-lock",
					Version: "v0.1.2",
				},
			},
		},
		{
			name: "pipfile-lock-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.PythonPipfileLockEntry{
					Hashes: []string{
						"sha1:ab8v88a8b88d8d8c88b8s765s47",
					},
					Index: "1",
				},
			},
		},
		{
			name: "python-requirements-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.PythonRequirementsEntry{
					Name:              "a",
					Extras:            []string{"a"},
					VersionConstraint: "a",
					URL:               "a",
					Markers:           "a",
				},
			},
		},
		{
			name: "binary-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.BinarySignature{
					Matches: []syftPkg.ClassifierMatch{
						{
							Classifier: "node",
						},
					},
				},
			},
		},
		{
			name: "nix-store-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.NixStoreEntry{
					OutputHash: "a",
					Output:     "a",
					Files: []string{
						"a",
					},
				},
			},
		},
		{
			name: "linux-kernel-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.LinuxKernel{
					Name:            "a",
					Architecture:    "a",
					Version:         "a",
					ExtendedVersion: "a",
					BuildTime:       "a",
					Author:          "a",
					Format:          "a",
					RWRootFS:        true,
					SwapDevice:      10,
					RootDevice:      11,
					VideoMode:       "a",
				},
			},
		},
		{
			name: "linux-kernel-module-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.LinuxKernelModule{
					Name:          "a",
					Version:       "a",
					SourceVersion: "a",
					Path:          "a",
					Description:   "a",
					Author:        "a",
					License:       "a",
					KernelVersion: "a",
					VersionMagic:  "a",
					Parameters: map[string]syftPkg.LinuxKernelModuleParameter{
						"a": {
							Type:        "a",
							Description: "a",
						},
					},
				},
			},
		},
		{
			name: "r-description-file-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.RDescription{
					Title:            "a",
					Description:      "a",
					Author:           "a",
					Maintainer:       "a",
					URL:              []string{"a"},
					Repository:       "a",
					Built:            "a",
					NeedsCompilation: true,
					Imports:          []string{"a"},
					Depends:          []string{"a"},
					Suggests:         []string{"a"},
				},
			},
		},
		{
			name: "dotnet-portable-executable-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.DotnetPortableExecutableEntry{
					AssemblyVersion: "a",
					LegalCopyright:  "a",
					Comments:        "a",
					InternalName:    "a",
					CompanyName:     "a",
					ProductName:     "a",
					ProductVersion:  "a",
				},
			},
		},
		{
			name: "swift-package-manager-metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.SwiftPackageManagerResolvedEntry{
					Revision: "a",
				},
			},
		},
		{
			name: "swipl-pack-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.SwiplPackEntry{
					Name:          "a",
					Version:       "a",
					Author:        "a",
					AuthorEmail:   "a",
					Packager:      "a",
					PackagerEmail: "a",
					Homepage:      "a",
					Dependencies: []string{
						"a",
					},
				},
			},
		},
		{
			name: "conaninfo-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.ConaninfoEntry{
					Ref:       "a",
					PackageID: "a",
				},
			},
		},
		{
			name: "rust-binary-audit-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.RustBinaryAuditEntry{
					Name:    "a",
					Version: "a",
					Source:  "a",
				},
			},
		},
		{
			name: "python-poetry-lock-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.PythonPoetryLockEntry{Index: "some-index"},
			},
		},
		{
			name: "yarn-lock-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.YarnLockEntry{
					Resolved:  "some-resolution",
					Integrity: "some-digest",
				},
			},
		},
		{
			name: "wordpress-plugin-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.WordpressPluginEntry{
					PluginInstallDirectory: "a",
					Author:                 "a",
					AuthorURI:              "a",
				},
			},
		},
		{
			name: "elf-binary-package",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.ELFBinaryPackageNoteJSONPayload{
					Type:         "a",
					Vendor:       "a",
					System:       "a",
					SourceRepo:   "a",
					Commit:       "a",
					Architecture: "x86_64",
				},
			},
			arch: "x86_64",
		},
		{
			name: "php-pecl-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.PhpPeclEntry{
					Name:    "a",
					Version: "a",
					License: []string{"a"},
				},
			},
		},
		{
			name: "php-pear-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.PhpPearEntry{
					Name:    "a",
					Version: "a",
				},
			},
		},
		{
			name: "lua-rocks-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.LuaRocksPackage{
					Name:         "a",
					Version:      "a",
					License:      "a",
					Homepage:     "a",
					Description:  "a",
					URL:          "a",
					Dependencies: map[string]string{"b": "c"},
				},
			},
		},
		{
			name: "ocaml-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.OpamPackage{
					Name:         "a",
					Version:      "a",
					Licenses:     []string{"a"},
					URL:          "a",
					Checksums:    []string{"a"},
					Homepage:     "a",
					Dependencies: []string{"a"},
				},
			},
		},
		{
			name: "jvm-installation-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.JavaVMInstallation{
					Release: syftPkg.JavaVMRelease{
						Implementor:        "a",
						ImplementorVersion: "a",
						JavaRuntimeVersion: "b",
						JavaVersion:        "c",
						JavaVersionDate:    "a",
						Libc:               "a",
						Modules:            []string{"a"},
						OsArch:             "a",
						OsName:             "a",
						OsVersion:          "a",
						Source:             "a",
						BuildSource:        "a",
						BuildSourceRepo:    "a",
						SourceRepo:         "a",
						FullVersion:        "d",
						SemanticVersion:    "e",
						BuildInfo:          "a",
						JvmVariant:         "a",
						JvmVersion:         "a",
						ImageType:          "a",
						BuildType:          "a",
					},
					Files: []string{"a"},
				},
			},
			metadata: JavaVMInstallationMetadata{
				Release: JavaVMReleaseMetadata{
					JavaRuntimeVersion: "b",
					JavaVersion:        "c",
					FullVersion:        "d",
					SemanticVersion:    "e",
				},
			},
		},
		{
			name: "dotnet-package-lock-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.DotnetPackagesLockEntry{
					Name:        "AutoMapper",
					Version:     "13.0.1",
					ContentHash: "/Fx1SbJ16qS7dU4i604Sle+U9VLX+WSNVJggk6MupKVkYvvBm4XqYaeFuf67diHefHKHs50uQIS2YEDFhPCakQ==",
					Type:        "Direct",
				},
			},
		},
		{
			name: "bitnami-sbom-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.BitnamiSBOMEntry{
					Name:         "a",
					Version:      "1",
					Architecture: "amd64",
				},
			},
			arch: "amd64",
		},
		{
			name: "terraform-lock-provider-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.TerraformLockProviderEntry{
					URL:         "registry.terraform.io/hashicorp/aws",
					Version:     "5.72.1",
					Constraints: "> 5.72.0",
					Hashes: []string{
						"h1:jhd5O5o0CfZCNEwwN0EiDAzb7ApuFrtxJqa6HXW4EKE=",
						"zh:0dea6843836e926d33469b48b948744079023816d16a2ff7666bcfb6aa3522d4",
						"zh:195fa9513f75800a0d62797ebec75ee73e9b8c28d713fe9b63d3b1d1eec129b3",
					},
				},
			},
		},
		{
			name: "pe binary metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.PEBinary{
					VersionResources: syftPkg.KeyValues{
						{
							Key:   "k",
							Value: "k",
						},
					},
				},
			},
		},
		{
			name: "uv lock metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.PythonUvLockEntry{
					Index: "https://pypi.org/simple",
					Dependencies: []syftPkg.PythonUvLockDependencyEntry{
						{Name: "certifi"},
						{Name: "charset-normalizer"},
						{Name: "idna"},
						{Name: "urllib3"},
					},
				},
			},
		},
		{
			name: "conda meta package metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.CondaMetaPackage{
					Name:        "numpy",
					Version:     "1.21.0",
					Build:       "py39h20b1b1c_0",
					BuildNumber: 0,
					Channel:     "conda-forge",
					Arch:        "x86_64",
				},
			},
			arch: "x86_64",
		},
		{
			name: "golang source entry metadata",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.GolangSourceEntry{
					H1Digest:        "h1:some-hash-value",
					OperatingSystem: "linux",
					Architecture:    "amd64",
					BuildTags:       "release",
					CgoEnabled:      true,
				},
			},
			metadata: GolangSourceMetadata{
				H1Digest:        "h1:some-hash-value",
				OperatingSystem: "linux",
				Architecture:    "amd64",
				BuildTags:       "release",
				CgoEnabled:      true,
			},
			arch: "amd64",
		},
		{
			name: "snap-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.SnapEntry{
					SnapType:     "app",
					Base:         "core22",
					SnapName:     "test-snap",
					SnapVersion:  "1.0.0",
					Architecture: "amd64",
				},
			},
			arch: "amd64",
		},
		{
			name: "python-pdm-lock-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.PythonPdmLockEntry{
					Summary: "Test package",
					Files: []syftPkg.PythonPdmFileEntry{
						{
							URL: "test/file.py",
						},
					},
					Dependencies: []string{"dependency1", "dependency2"},
				},
			},
		},
		{
			name: "javascript-pnpm-lock-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.PnpmLockEntry{
					Resolution: syftPkg.PnpmLockResolution{
						Integrity: "",
					},
					Dependencies: map[string]string{
						"dependency1": "1.2.3",
						"dependency2": "4.5.6"},
				},
			},
		},
		{
			// the model architecture ("arch") is not a CPU architecture, so the package has none
			name: "gguf-file-header",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.GGUFFileHeader{
					GGUFVersion:  1,
					FileSize:     2,
					Architecture: "arch",
					Quantization: "quant",
					Parameters:   3,
					TensorCount:  4,
					RemainingKeyValues: map[string]any{
						"key1": "value1",
					},
					MetadataKeyValuesHash: "f00bar123",
				},
			},
		},
		{
			name: "apple-app-bundle-entry",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.AppleAppBundleEntry{
					BundleIdentifier:     "com.apple.Safari",
					Name:                 "Safari",
					DisplayName:          "Safari",
					Executable:           "Safari",
					ShortVersion:         "17.0",
					Version:              "17600.1.1",
					PackageType:          "APPL",
					SupportedPlatforms:   []string{"MacOSX"},
					MinimumSystemVersion: "14.0",
					MinimumOSVersion:     "14.0",
					Copyright:            "Copyright © 2024 Apple Inc.",
					PlatformName:         "macosx",
					SDKName:              "macosx14.0",
				},
			},
		},
		{
			name: "vcpkg-manifest",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.VcpkgManifest{
					Description:   []string{"Test package"},
					Documentation: "https://example.com/docs",
					FullVersion:   "1.2.3#1",
					Version:       "1.2.3",
					PortVersion:   1,
					Maintainers:   []string{"maintainer1"},
					Name:          "test-package",
					Supports:      "!windows",
					Registry: &syftPkg.VcpkgRegistryEntry{
						Baseline:   "abc123",
						Kind:       syftPkg.Git,
						Packages:   []string{"test-package"},
						Repository: "https://github.com/microsoft/vcpkg",
					},
					Triplet: "x64-linux",
				},
			},
		},
		{
			name: "safetensors-model-info",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.SafeTensorsModelInfo{
					Format:       "safetensors",
					Architecture: "LlamaForCausalLM",
					Quantization: "BF16",
					Parameters:   7000000000,
					TensorCount:  291,
					TotalSize:    "13476839424",
					ShardCount:   2,
					UserMetadata: syftPkg.KeyValues{
						{
							Key:   "key1",
							Value: "value1",
						},
					},
					MetadataHash: "abc123",
					Parts: []syftPkg.SafeTensorsModelInfo{
						{
							Format:       "safetensors",
							TensorCount:  145,
							MetadataHash: "def456",
						},
					},
				},
			},
		},
		{
			name: "cpan-distribution",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.CpanDistribution{
					Dist:   "URI-5.35",
					Author: "OALDERS",
					Path:   "O/OA/OALDERS/URI-5.35.tar.gz",
					Modules: []syftPkg.CpanModule{
						{
							Name:    "URI::Escape",
							Version: "5.35",
						},
					},
					Files: []string{"/usr/local/share/perl5/URI/Escape.pm"},
				},
			},
		},
		{
			name: "cpan-unpacked-release",
			syftPkg: syftPkg.Package{
				Metadata: syftPkg.CpanUnpackedRelease{
					Modules: []syftPkg.CpanModule{
						{
							Name:    "URI::Escape",
							Version: "5.35",
						},
					},
				},
			},
		},
		{
			name: "metadata arch preferred over purl",
			syftPkg: syftPkg.Package{
				PURL:     "pkg:rpm/redhat/glibc@2.28-1.el8?arch=aarch64",
				Metadata: syftPkg.RpmDBEntry{Arch: "x86_64"},
			},
			arch: "x86_64",
		},
		{
			name: "arch falls back to purl when metadata has none",
			syftPkg: syftPkg.Package{
				PURL:     "pkg:deb/debian/libc6@2.36-9?arch=arm64&distro=debian-12",
				Metadata: syftPkg.DpkgDBEntry{Package: "libc6"},
			},
			arch: "arm64",
		},
		{
			name: "arch falls back to purl when there is no metadata",
			syftPkg: syftPkg.Package{
				PURL: "pkg:rpm/redhat/glibc@2.28-1.el8?arch=src",
			},
			arch: "src",
		},
		{
			name: "purl without arch",
			syftPkg: syftPkg.Package{
				PURL: "pkg:npm/lodash@4.17.21",
			},
		},
		{
			name: "invalid purl",
			syftPkg: syftPkg.Package{
				PURL: "not-a-purl",
			},
		},
	}

	// capture each observed metadata type, we should see all of them relate to what syft provides by the end of testing
	tester := testutil.NewPackageMetadataCompletionTester(t)

	// run all of our cases
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tester.Tested(t, test.syftPkg.Metadata)
			p := New(test.syftPkg)
			assert.Equal(t, test.metadata, p.Metadata, "unexpected metadata")
			assert.Equal(t, test.upstreams, p.Upstreams, "unexpected upstream")
			assert.Equal(t, test.arch, p.Arch, "unexpected arch")
		})
	}
}

func TestFromCollection_DoesNotPanic(t *testing.T) {
	collection := syftPkg.NewCollection()

	examplePackage := syftPkg.Package{
		Name:    "test",
		Version: "1.2.3",
		Locations: file.NewLocationSet(
			file.NewLocation("/test-path"),
		),
		Type: syftPkg.NpmPkg,
	}

	collection.Add(examplePackage)
	// add it again!
	collection.Add(examplePackage)

	assert.NotPanics(t, func() {
		_ = FromCollection(collection, nil, SynthesisConfig{})
	})
}

func TestFromCollection_GeneratesCPEs(t *testing.T) {
	collection := syftPkg.NewCollection()

	collection.Add(syftPkg.Package{
		Name:    "first",
		Version: "1",
		CPEs: []cpe.CPE{
			{},
		},
	})

	collection.Add(syftPkg.Package{
		Name:    "second",
		Version: "2",
	})

	// doesn't generate cpes when no flag
	pkgs := FromCollection(collection, nil, SynthesisConfig{})
	assert.Len(t, pkgs[0].CPEs, 1)
	assert.Len(t, pkgs[1].CPEs, 0)

	// does generate cpes with the flag
	pkgs = FromCollection(collection, nil, SynthesisConfig{
		GenerateMissingCPEs: true,
	})
	assert.Len(t, pkgs[0].CPEs, 1)
	assert.Len(t, pkgs[1].CPEs, 1)
}

func Test_getNameAndELVersion(t *testing.T) {
	tests := []struct {
		name            string
		sourceRPM       string
		expectedName    string
		expectedVersion string
	}{
		{
			name:            "sqlite-3.26.0-6.el8.src.rpm",
			sourceRPM:       "sqlite-3.26.0-6.el8.src.rpm",
			expectedName:    "sqlite",
			expectedVersion: "3.26.0-6.el8",
		},
		{
			name:            "util-linux-ng-2.17.2-12.28.el6_9.src.rpm",
			sourceRPM:       "util-linux-ng-2.17.2-12.28.el6_9.src.rpm",
			expectedName:    "util-linux-ng",
			expectedVersion: "2.17.2-12.28.el6_9",
		},
		{
			name:            "util-linux-ng-2.17.2-12.28.el6_9.2.src.rpm",
			sourceRPM:       "util-linux-ng-2.17.2-12.28.el6_9.2.src.rpm",
			expectedName:    "util-linux-ng",
			expectedVersion: "2.17.2-12.28.el6_9.2",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actualName, actualVersion := getNameAndELVersion(test.sourceRPM)
			assert.Equal(t, test.expectedName, actualName)
			assert.Equal(t, test.expectedVersion, actualVersion)
		})
	}
}

func intRef(i int) *int {
	return &i
}

func TestFromPackages_OwnershipByFileOverlap(t *testing.T) {
	tests := []struct {
		name                   string
		syftPkgs               []syftPkg.Package
		relationships          []artifact.Relationship
		expectOverlapRelated   map[string][]string // pkg name -> names of related packages via overlap
		expectNoOverlapRelated []string            // pkg names that should have no overlap relationships
	}{
		{
			name: "recreates overlap relationships from owned files when no overlap relationships exist",
			syftPkgs: func() []syftPkg.Package {
				// APK package that owns /usr/bin/python3
				apk := syftPkg.Package{
					Name:    "python3",
					Version: "3.9.2",
					Type:    syftPkg.ApkPkg,
					Metadata: syftPkg.ApkDBEntry{
						Files: []syftPkg.ApkFileRecord{
							{Path: "/usr/bin/python3"},
						},
					},
				}
				apk.SetID()

				// binary package located at /usr/bin/python3
				bin := syftPkg.Package{
					Name:    "python",
					Version: "3.9.2",
					Type:    syftPkg.BinaryPkg,
					Locations: file.NewLocationSet(
						file.NewLocation("/usr/bin/python3"),
					),
				}
				bin.SetID()

				return []syftPkg.Package{apk, bin}
			}(),
			relationships: nil, // no relationships provided
			expectOverlapRelated: map[string][]string{
				"python": {"python3"}, // binary pkg should have overlap relationship to apk pkg
			},
			expectNoOverlapRelated: []string{"python3"},
		},
		{
			name: "does not recreate overlap when overlap relationships already exist",
			syftPkgs: func() []syftPkg.Package {
				apk := syftPkg.Package{
					Name:    "python3",
					Version: "3.9.2",
					Type:    syftPkg.ApkPkg,
					Metadata: syftPkg.ApkDBEntry{
						Files: []syftPkg.ApkFileRecord{
							{Path: "/usr/bin/python3"},
						},
					},
				}
				apk.SetID()

				bin := syftPkg.Package{
					Name:    "python",
					Version: "3.9.2",
					Type:    syftPkg.BinaryPkg,
					Locations: file.NewLocationSet(
						file.NewLocation("/usr/bin/python3"),
					),
				}
				bin.SetID()

				return []syftPkg.Package{apk, bin}
			}(),
			relationships: func() []artifact.Relationship {
				apk := syftPkg.Package{
					Name:    "python3",
					Version: "3.9.2",
					Type:    syftPkg.ApkPkg,
					Metadata: syftPkg.ApkDBEntry{
						Files: []syftPkg.ApkFileRecord{
							{Path: "/usr/bin/python3"},
						},
					},
				}
				apk.SetID()

				bin := syftPkg.Package{
					Name:    "python",
					Version: "3.9.2",
					Type:    syftPkg.BinaryPkg,
					Locations: file.NewLocationSet(
						file.NewLocation("/usr/bin/python3"),
					),
				}
				bin.SetID()

				return []artifact.Relationship{
					{
						From: apk,
						To:   bin,
						Type: artifact.OwnershipByFileOverlapRelationship,
					},
				}
			}(),
			// when relationships already exist, the existing relationship is used (inverted: bin -> apk)
			expectOverlapRelated: map[string][]string{
				"python": {"python3"},
			},
			expectNoOverlapRelated: []string{"python3"},
		},
		{
			name: "no overlap relationship when locations do not match owned files",
			syftPkgs: func() []syftPkg.Package {
				apk := syftPkg.Package{
					Name:    "python3",
					Version: "3.9.2",
					Type:    syftPkg.ApkPkg,
					Metadata: syftPkg.ApkDBEntry{
						Files: []syftPkg.ApkFileRecord{
							{Path: "/usr/bin/python3"},
						},
					},
				}
				apk.SetID()

				bin := syftPkg.Package{
					Name:    "node",
					Version: "18.0.0",
					Type:    syftPkg.BinaryPkg,
					Locations: file.NewLocationSet(
						file.NewLocation("/usr/bin/node"), // different path
					),
				}
				bin.SetID()

				return []syftPkg.Package{apk, bin}
			}(),
			relationships:          nil,
			expectNoOverlapRelated: []string{"python3", "node"},
		},
		{
			name: "does not create self-referencing overlap relationship",
			syftPkgs: func() []syftPkg.Package {
				// package that owns the same location it is found at
				apk := syftPkg.Package{
					Name:    "bash",
					Version: "5.1",
					Type:    syftPkg.ApkPkg,
					Locations: file.NewLocationSet(
						file.NewLocation("/usr/bin/bash"),
					),
					Metadata: syftPkg.ApkDBEntry{
						Files: []syftPkg.ApkFileRecord{
							{Path: "/usr/bin/bash"},
						},
					},
				}
				apk.SetID()

				return []syftPkg.Package{apk}
			}(),
			relationships:          nil,
			expectNoOverlapRelated: []string{"bash"},
		},
		{
			name: "multiple packages sharing owned file location",
			syftPkgs: func() []syftPkg.Package {
				apk := syftPkg.Package{
					Name:    "openssl",
					Version: "1.1.1",
					Type:    syftPkg.ApkPkg,
					Metadata: syftPkg.ApkDBEntry{
						Files: []syftPkg.ApkFileRecord{
							{Path: "/usr/lib/libssl.so"},
						},
					},
				}
				apk.SetID()

				apk2 := syftPkg.Package{
					Name:    "openssl-libs",
					Version: "1.1.1",
					Type:    syftPkg.ApkPkg,
					Metadata: syftPkg.ApkDBEntry{
						Files: []syftPkg.ApkFileRecord{
							{Path: "/usr/lib/libssl.so"},
						},
					},
				}
				apk2.SetID()

				bin := syftPkg.Package{
					Name:    "openssl-binary",
					Version: "1.1.1",
					Type:    syftPkg.BinaryPkg,
					Locations: file.NewLocationSet(
						file.NewLocation("/usr/lib/libssl.so"),
					),
				}
				bin.SetID()

				return []syftPkg.Package{apk, apk2, bin}
			}(),
			relationships: nil,
			expectOverlapRelated: map[string][]string{
				"openssl-binary": {"openssl", "openssl-libs"},
			},
			expectNoOverlapRelated: []string{"openssl", "openssl-libs"},
		},
		{
			name: "package without FileOwner metadata does not create overlap",
			syftPkgs: func() []syftPkg.Package {
				npm := syftPkg.Package{
					Name:    "lodash",
					Version: "4.17.21",
					Type:    syftPkg.NpmPkg,
					Locations: file.NewLocationSet(
						file.NewLocation("/app/node_modules/lodash"),
					),
				}
				npm.SetID()

				npm2 := syftPkg.Package{
					Name:    "underscore",
					Version: "1.13.0",
					Type:    syftPkg.NpmPkg,
					Locations: file.NewLocationSet(
						file.NewLocation("/app/node_modules/underscore"),
					),
				}
				npm2.SetID()

				return []syftPkg.Package{npm, npm2}
			}(),
			relationships:          nil,
			expectNoOverlapRelated: []string{"lodash", "underscore"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkgs := FromPackages(tt.syftPkgs, tt.relationships, SynthesisConfig{})

			pkgByName := map[string]*Package{}
			for _, p := range pkgs {
				pkgByName[p.Name] = p
			}

			for pkgName, expectedRelated := range tt.expectOverlapRelated {
				p, ok := pkgByName[pkgName]
				if !ok {
					t.Fatalf("expected package %q not found in results", pkgName)
				}

				related := p.RelatedPackages[artifact.OwnershipByFileOverlapRelationship]
				var relatedNames []string
				for _, r := range related {
					relatedNames = append(relatedNames, r.Name)
				}

				assert.ElementsMatch(t, expectedRelated, relatedNames,
					"package %q should have overlap relationships with %v, got %v", pkgName, expectedRelated, relatedNames)
			}

			for _, pkgName := range tt.expectNoOverlapRelated {
				p, ok := pkgByName[pkgName]
				if !ok {
					t.Fatalf("expected package %q not found in results", pkgName)
				}

				related := p.RelatedPackages[artifact.OwnershipByFileOverlapRelationship]
				assert.Empty(t, related,
					"package %q should have no overlap relationships, got %d", pkgName, len(related))
			}
		})
	}
}

func Test_RemovePackagesByOverlap(t *testing.T) {
	tests := []struct {
		name             string
		sbom             *sbom.SBOM
		expectedPackages []string
	}{
		{
			name: "includes all packages without overlap",
			sbom: catalogWithOverlaps(
				[]string{":go@1.18", "apk:node@19.2-r1", "binary:python@3.9"},
				[]string{}),
			expectedPackages: []string{":go@1.18", "apk:node@19.2-r1", "binary:python@3.9"},
		},
		{
			name: "excludes single package by overlap",
			sbom: withLinuxRelease(catalogWithOverlaps(
				[]string{"apk:go@1.18", "apk:node@19.2-r1", "binary:node@19.2"},
				[]string{"apk:node@19.2-r1 -> binary:node@19.2"}), "rhel"),
			expectedPackages: []string{"apk:go@1.18", "apk:node@19.2-r1"},
		},
		{
			name: "does not exclude if OS package owns OS package",
			sbom: catalogWithOverlaps(
				[]string{"rpm:perl@5.3-r1", "rpm:libperl@5.3"},
				[]string{"rpm:perl@5.3-r1 -> rpm:libperl@5.3"}),
			expectedPackages: []string{"rpm:libperl@5.3", "rpm:perl@5.3-r1"},
		},
		{
			name: "does not exclude if owning package is non-OS",
			sbom: withLinuxRelease(catalogWithOverlaps(
				[]string{"python:urllib3@1.2.3", "python:otherlib@1.2.3"},
				[]string{"python:urllib3@1.2.3 -> python:otherlib@1.2.3"}), "rhel"),
			expectedPackages: []string{"python:otherlib@1.2.3", "python:urllib3@1.2.3"},
		},
		{
			name: "excludes multiple package by overlap",
			sbom: withLinuxRelease(catalogWithOverlaps(
				[]string{"apk:go@1.18", "apk:node@19.2-r1", "binary:node@19.2", "apk:python@3.9-r9", "binary:python@3.9"},
				[]string{"apk:node@19.2-r1 -> binary:node@19.2", "apk:python@3.9-r9 -> binary:python@3.9"}), "rhel"),
			expectedPackages: []string{"apk:go@1.18", "apk:node@19.2-r1", "apk:python@3.9-r9"},
		},
		{
			name: "does not exclude with different types",
			sbom: catalogWithOverlaps(
				[]string{"rpm:node@19.2-r1", "apk:node@19.2"},
				[]string{"rpm:node@19.2-r1 -> apk:node@19.2"}),
			expectedPackages: []string{"apk:node@19.2", "rpm:node@19.2-r1"},
		},
		{
			name: "does not exclude if OS package owns OS package",
			sbom: catalogWithOverlaps(
				[]string{"rpm:perl@5.3-r1", "rpm:libperl@5.3"},
				[]string{"rpm:perl@5.3-r1 -> rpm:libperl@5.3"}),
			expectedPackages: []string{"rpm:libperl@5.3", "rpm:perl@5.3-r1"},
		},
		{
			name: "does not exclude if owning package is non-OS",
			sbom: catalogWithOverlaps(
				[]string{"python:urllib3@1.2.3", "python:otherlib@1.2.3"},
				[]string{"python:urllib3@1.2.3 -> python:otherlib@1.2.3"}),
			expectedPackages: []string{"python:otherlib@1.2.3", "python:urllib3@1.2.3"},
		},
		{
			name: "python bindings for system RPM install",
			sbom: withLinuxRelease(catalogWithOverlaps(
				[]string{"rpm:python3-rpm@4.14.3-26.el8", "python:rpm@4.14.3"},
				[]string{"rpm:python3-rpm@4.14.3-26.el8 -> python:rpm@4.14.3"}), "rhel"),
			expectedPackages: []string{"rpm:python3-rpm@4.14.3-26.el8"},
		},
		{
			name: "amzn linux doesn't remove packages in this way",
			sbom: withLinuxRelease(catalogWithOverlaps(
				[]string{"rpm:python3-rpm@4.14.3-26.el8", "python:rpm@4.14.3"},
				[]string{"rpm:python3-rpm@4.14.3-26.el8 -> python:rpm@4.14.3"}), "amzn"),
			expectedPackages: []string{"rpm:python3-rpm@4.14.3-26.el8", "python:rpm@4.14.3"},
		},
		{
			name: "remove overlapping package when parent version is prefix of child version",
			sbom: withLinuxRelease(catalogWithOverlaps(
				[]string{"rpm:kernel-rt-core@5.14.0-503.40.1.el9_5", "linux-kernel:linux-kernel@5.14.0-503.40.1.el9_5.x86_64+rt"},
				[]string{"rpm:kernel-rt-core@5.14.0-503.40.1.el9_5 -> linux-kernel:linux-kernel@5.14.0-503.40.1.el9_5.x86_64+rt"}), "rhel"),
			expectedPackages: []string{"rpm:kernel-rt-core@5.14.0-503.40.1.el9_5"},
		},
		{
			name: "remove overlapping package when child version is prefix of parent version",
			sbom: withLinuxRelease(catalogWithOverlaps(
				[]string{"rpm:kernel-rt-core@5.14.0-503.40.1.el9_5+rt", "linux-kernel:linux-kernel@5.14.0-503.40.1.el9_5"},
				[]string{"rpm:kernel-rt-core@5.14.0-503.40.1.el9_5+rt -> linux-kernel:linux-kernel@5.14.0-503.40.1.el9_5"}), "rhel"),
			expectedPackages: []string{"rpm:kernel-rt-core@5.14.0-503.40.1.el9_5+rt"},
		},
		{
			name: "do not remove overlapping package when versions are not similar",
			sbom: withLinuxRelease(catalogWithOverlaps(
				[]string{"rpm:kernel@5.14.0-503.40.1.el9_5", "linux-kernel:linux-kernel@6.17"},
				[]string{"rpm:kernel@5.14.0-503.40.1.el9_5 -> linux-kernel:linux-kernel@6.17"}), "rhel"),
			expectedPackages: []string{"rpm:kernel@5.14.0-503.40.1.el9_5", "linux-kernel:linux-kernel@6.17"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			d := distro.FromRelease(test.sbom.Artifacts.LinuxDistribution, distro.DefaultFixChannels())
			pkgs := FromCollection(test.sbom.Artifacts.Packages, test.sbom.Relationships, SynthesisConfig{}, func(out *Package, purl packageurl.PackageURL, pkg syftPkg.Package) {
				out.Distro = d
			})
			pkgs = removePackagesByOverlap(pkgs)
			var pkgNames []string
			for _, p := range pkgs {
				pkgNames = append(pkgNames, fmt.Sprintf("%s:%s@%s", p.Type, p.Name, p.Version))
			}
			assert.EqualValues(t, test.expectedPackages, pkgNames)
		})
	}
}

func Test_ExcludeRetainsCorrectRelationships(t *testing.T) {
	// Create an apk package that owns a python package via file overlap
	apkPkg := syftPkg.Package{
		Type:      syftPkg.ApkPkg,
		Name:      "py3-pip",
		Version:   "23.0-r0",
		Locations: file.NewLocationSet(file.NewLocation("/lib/apk/db/installed")),
	}
	apkPkg.SetID()

	pythonPkg := syftPkg.Package{
		Type:      syftPkg.PythonPkg,
		Name:      "pip",
		Version:   "23.0",
		Locations: file.NewLocationSet(file.NewLocation("/usr/lib/python3.11/site-packages/pip")),
	}
	pythonPkg.SetID()

	// Create an rpm package that owns a npm package via file overlap
	rpmPkg := syftPkg.Package{
		Type:      syftPkg.RpmPkg,
		Name:      "npm",
		Version:   "3.0.",
		PURL:      "pkg:rpm/npm@3.0.5-r0?distro=rhel:9",
		Locations: file.NewLocationSet(file.NewLocation("/lib/rpmdb")),
	}
	rpmPkg.SetID()

	npmPkg := syftPkg.Package{
		Type:      syftPkg.NpmPkg,
		Name:      "npm",
		Version:   "3.0.5",
		Locations: file.NewLocationSet(file.NewLocation("/usr/lib/npm")),
	}
	npmPkg.SetID()

	// Additional packages at locations that will be excluded
	excludedPkg1 := syftPkg.Package{
		Type:      syftPkg.PythonPkg,
		Name:      "requests",
		Version:   "2.28.0",
		Locations: file.NewLocationSet(file.NewLocation("/excluded/lib/python3.11/site-packages/requests")),
	}
	excludedPkg1.SetID()

	excludedPkg2 := syftPkg.Package{
		Type:      syftPkg.PythonPkg,
		Name:      "urllib3",
		Version:   "1.26.0",
		Locations: file.NewLocationSet(file.NewLocation("/excluded/lib/python3.11/site-packages/urllib3")),
	}
	excludedPkg2.SetID()

	catalog := syftPkg.NewCollection(excludedPkg1, excludedPkg2, rpmPkg, npmPkg, apkPkg, pythonPkg)

	relationships := []artifact.Relationship{
		{
			From: apkPkg,
			To:   pythonPkg,
			Type: artifact.OwnershipByFileOverlapRelationship,
		},
		{
			From: rpmPkg,
			To:   npmPkg,
			Type: artifact.OwnershipByFileOverlapRelationship,
		},
	}

	s := &sbom.SBOM{
		Artifacts: sbom.Artifacts{
			Packages:          catalog,
			LinuxDistribution: &linux.Release{ID: "alpine"},
		},
		Relationships: relationships,
	}

	d := distro.FromRelease(s.Artifacts.LinuxDistribution, nil)
	pkgs := FromCollection(s.Artifacts.Packages, s.Relationships, SynthesisConfig{},
		setDistroFromPURL(func(d *distro.Distro) {}),
		func(out *Package, _ packageurl.PackageURL, _ syftPkg.Package) {
			if out.Type == syftPkg.ApkPkg {
				out.Distro = d
			}
		})

	assert.Len(t, pkgs, 6)

	// alpine is not a comprehensive distro and python is not a binary package,
	// rpm is a comprehensive that should remove the overlapping npm package
	pkgs = removePackagesByOverlap(pkgs)
	assert.Len(t, pkgs, 5)

	// apply exclusions to filter out packages at /excluded/**
	filtered, err := filterPackageExclusions(pkgs, []string{"/excluded/**"})
	assert.NoError(t, err)
	assert.Len(t, filtered, 3)

	// verify only the apk and python pip language packages remain
	var apkGrypePkg, pythonGrypePkg, npmGrypePkg *Package
	for _, p := range filtered {
		switch p.Name {
		case "py3-pip":
			apkGrypePkg = p
		case "pip":
			pythonGrypePkg = p
		case "npm":
			npmGrypePkg = p
		}
	}
	assert.NotNil(t, apkGrypePkg)
	assert.NotNil(t, pythonGrypePkg)
	assert.NotNil(t, npmGrypePkg)

	// the python package should have the apk package as its overlap owner
	// (OwnershipByFileOverlapRelationship is inverted in FromPackages: child -> parent)
	overlapping := pythonGrypePkg.RelatedPackages[artifact.OwnershipByFileOverlapRelationship]
	assert.Len(t, overlapping, 1)
	assert.Equal(t, "py3-pip", overlapping[0].Name)
	assert.NotEmpty(t, overlapping[0].ID)
	assert.Equal(t, apkGrypePkg.ID, overlapping[0].ID)
}

func catalogWithOverlaps(packages []string, overlaps []string) *sbom.SBOM {
	var pkgs []syftPkg.Package
	var relationships []artifact.Relationship

	toPkg := func(str string) syftPkg.Package {
		var typ, name, version string
		s := strings.Split(strings.TrimSpace(str), ":")
		if len(s) > 1 {
			typ = s[0]
			str = s[1]
		}
		s = strings.Split(str, "@")
		name = s[0]
		if len(s) > 1 {
			version = s[1]
		}

		p := syftPkg.Package{
			Type:    syftPkg.Type(typ),
			Name:    name,
			Version: version,
		}
		p.SetID()

		return p
	}

	for _, pkg := range packages {
		p := toPkg(pkg)
		pkgs = append(pkgs, p)
	}

	for i, overlap := range overlaps {
		parts := strings.Split(overlap, "->")
		if len(parts) < 2 {
			panic("invalid overlap, use -> to specify, e.g.: pkg1->pkg2")
		}
		from := toPkg(parts[0])
		to := toPkg(parts[1])

		// The catalog will type check whether To or From is a pkg.Package or a *pkg.Package.
		// Previously, there was a bug where Grype assumed that From was always a pkg.Package.
		// Therefore, intentionally mix pointer and non-pointer packages to prevent Grype from
		// assuming which is which again. (The correct usage, calling catalog.Package, always
		// returns a *pkg.Package, and doesn't rely on any type assertion.)
		if i%2 == 0 {
			relationships = append(relationships, artifact.Relationship{
				From: &from,
				To:   &to,
				Type: artifact.OwnershipByFileOverlapRelationship,
			})
		} else {
			relationships = append(relationships, artifact.Relationship{
				From: from,
				To:   to,
				Type: artifact.OwnershipByFileOverlapRelationship,
			})
		}
	}

	catalog := syftPkg.NewCollection(pkgs...)

	return &sbom.SBOM{
		Artifacts: sbom.Artifacts{
			Packages: catalog,
		},
		Relationships: relationships,
	}
}

func withLinuxRelease(s *sbom.SBOM, id string) *sbom.SBOM {
	s.Artifacts.LinuxDistribution = &linux.Release{
		ID: id,
	}
	return s
}

func strRef(s string) *string {
	return &s
}

func Test_distroFeedIsComprehensive(t *testing.T) {
	tests := []struct {
		name string
		dst  *distro.Distro
		want bool
	}{
		{name: "nil distro", dst: nil, want: false},
		{name: "debian", dst: distro.New(distro.Debian, "13", ""), want: true},
		{name: "like debian", dst: distro.New(distro.Type("custom"), "1", "", "debian"), want: true},
		{name: "amazon linux like rhel", dst: distro.New(distro.AmazonLinux, "2", "", "rhel"), want: false},
		{name: "dhi like debian", dst: distro.New(distro.DHI, "13", "", "debian"), want: false},
		{name: "dhi like alpine", dst: distro.New(distro.DHI, "3.24", "", "alpine"), want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, distroFeedIsComprehensive(tt.dst))
		})
	}
}

func TestIsOSPackage(t *testing.T) {
	assert.False(t, isOSPackage(nil))
	for _, osType := range []syftPkg.Type{syftPkg.DebPkg, syftPkg.RpmPkg, syftPkg.PortagePkg, syftPkg.AlpmPkg, syftPkg.ApkPkg} {
		assert.True(t, isOSPackage(&Package{Type: osType}), "expected %s to be OS package", osType)
	}
	for _, nonOSType := range []syftPkg.Type{syftPkg.PythonPkg, syftPkg.GoModulePkg, syftPkg.BinaryPkg, syftPkg.NpmPkg} {
		assert.False(t, isOSPackage(&Package{Type: nonOSType}), "expected %s not to be OS package", nonOSType)
	}
}

func testLocationSet(paths ...string) file.LocationSet {
	locs := make([]file.Location, len(paths))
	for i, p := range paths {
		locs[i] = file.NewLocation(p)
	}
	return file.NewLocationSet(locs...)
}

func testDebPkg(name, ver string, locs, owned []string) syftPkg.Package {
	files := make([]syftPkg.DpkgFileRecord, len(owned))
	for i, p := range owned {
		files[i] = syftPkg.DpkgFileRecord{Path: p}
	}
	p := syftPkg.Package{
		Name: name, Version: ver, Type: syftPkg.DebPkg,
		Locations: testLocationSet(locs...),
		Metadata:  syftPkg.DpkgDBEntry{Package: name, Version: ver, Files: files},
	}
	p.SetID()
	return p
}

func testRpmPkg(name, ver, rel string, locs, owned []string) syftPkg.Package {
	files := make([]syftPkg.RpmFileRecord, len(owned))
	for i, p := range owned {
		files[i] = syftPkg.RpmFileRecord{Path: p}
	}
	p := syftPkg.Package{
		Name: name, Version: ver + "-" + rel, Type: syftPkg.RpmPkg,
		Locations: testLocationSet(locs...),
		Metadata:  syftPkg.RpmDBEntry{Name: name, Version: ver, Release: rel, Files: files},
	}
	p.SetID()
	return p
}

func TestFromPackages_OwnershipByFileOverlap_OSPackages(t *testing.T) {
	const (
		dpkgStatusPath    = "/var/lib/dpkg/status"
		curlCopyrightPath = "/usr/share/doc/curl/copyright"
		curlBinPath       = "/usr/bin/curl"
		pkgCopyrightPath  = "/usr/share/doc/python3-packaging/copyright"
	)

	t.Run("deb versions across layers sharing copyright and dpkg metadata do not overlap", func(t *testing.T) {
		locs := []string{dpkgStatusPath, "/var/lib/dpkg/info/curl.md5sums", curlCopyrightPath}
		owned := []string{curlBinPath, curlCopyrightPath}
		pkgs := FromPackages([]syftPkg.Package{
			testDebPkg("curl", "7.81.0-1ubuntu1.30", locs, owned),
			testDebPkg("curl", "7.81.0-1", locs, owned),
		}, nil, SynthesisConfig{})
		require.Len(t, pkgs, 2)
		for _, p := range pkgs {
			assert.Empty(t, p.RelatedPackages[artifact.OwnershipByFileOverlapRelationship], "OS package %s@%s must not overlap", p.Name, p.Version)
		}
	})

	t.Run("OS packages sharing a non-forbidden path do not create OS-to-OS overlap", func(t *testing.T) {
		pkgs := FromPackages([]syftPkg.Package{
			testRpmPkg("curl", "7.76.1", "1.el9", []string{curlBinPath}, []string{curlBinPath}),
			testRpmPkg("curl", "7.76.1", "29.el9", []string{curlBinPath}, []string{curlBinPath}),
		}, nil, SynthesisConfig{})
		require.Len(t, pkgs, 2)
		for _, p := range pkgs {
			assert.Empty(t, p.RelatedPackages[artifact.OwnershipByFileOverlapRelationship], "OS package %s@%s must not overlap", p.Name, p.Version)
		}
	})

	t.Run("OS package still owns non-OS package via real files without duplicating owner", func(t *testing.T) {
		locs := []string{dpkgStatusPath, pkgCopyrightPath}
		pyFiles := []string{
			"/usr/lib/python3/dist-packages/packaging-24.0.dist-info/METADATA",
			"/usr/lib/python3/dist-packages/packaging-24.0.dist-info/RECORD",
		}
		debV1 := testDebPkg("python3-packaging", "24.0-1", locs, append([]string{pkgCopyrightPath}, pyFiles...))
		debV2 := testDebPkg("python3-packaging", "24.0-2", locs, []string{pkgCopyrightPath})
		pyPkg := syftPkg.Package{Name: "packaging", Version: "24.0", Type: syftPkg.PythonPkg, Locations: testLocationSet(pyFiles...)}
		pyPkg.SetID()

		pkgs := FromPackages([]syftPkg.Package{debV1, debV2, pyPkg}, nil, SynthesisConfig{})
		byID := map[ID]*Package{}
		for _, p := range pkgs {
			byID[p.ID] = p
		}
		require.Len(t, byID, 3)
		assert.Empty(t, byID[ID(debV1.ID())].RelatedPackages[artifact.OwnershipByFileOverlapRelationship])
		assert.Empty(t, byID[ID(debV2.ID())].RelatedPackages[artifact.OwnershipByFileOverlapRelationship])
		related := byID[ID(pyPkg.ID())].RelatedPackages[artifact.OwnershipByFileOverlapRelationship]
		require.Len(t, related, 1)
		assert.Equal(t, ID(debV1.ID()), related[0].ID)
	})
}

func TestFromPackages_OwnershipByFileOverlap_InputEdges(t *testing.T) {
	const (
		name     = "curl"
		statusDB = "/var/lib/dpkg/status"
		binPath  = "/usr/bin/curl"
	)
	patched := testDebPkg(name, "7.81.0-1ubuntu1.30", []string{statusDB}, []string{binPath})
	vulnerable := testDebPkg(name, "7.81.0-1", []string{statusDB}, []string{binPath})
	binCurl := syftPkg.Package{Name: name, Version: "7.81.0", Type: syftPkg.BinaryPkg, Locations: testLocationSet(binPath)}
	binCurl.SetID()
	rels := []artifact.Relationship{
		{From: patched, To: vulnerable, Type: artifact.OwnershipByFileOverlapRelationship},
		{From: patched, To: binCurl, Type: artifact.OwnershipByFileOverlapRelationship},
	}

	pkgs := FromPackages([]syftPkg.Package{patched, vulnerable, binCurl}, rels, SynthesisConfig{})
	byID := map[ID]*Package{}
	for _, p := range pkgs {
		byID[p.ID] = p
	}
	require.Len(t, byID, 3)
	// an input overlap edge onto an OS package is dropped
	assert.Empty(t, byID[ID(vulnerable.ID())].RelatedPackages[artifact.OwnershipByFileOverlapRelationship])
	// an input overlap edge onto a non-OS package is kept
	related := byID[ID(binCurl.ID())].RelatedPackages[artifact.OwnershipByFileOverlapRelationship]
	require.Len(t, related, 1)
	assert.Equal(t, ID(patched.ID()), related[0].ID)
}

func TestFromPackages_OwnershipByFileOverlap_ForbiddenPaths(t *testing.T) {
	const (
		apkInstalledDB    = "/lib/apk/db/installed"
		dpkgStatusPath    = "/var/lib/dpkg/status"
		curlCopyrightPath = "/usr/share/doc/curl/copyright"
	)
	forbiddenPaths := []string{
		curlCopyrightPath,
		"usr/share/doc/curl/copyright",
		dpkgStatusPath,
		"/var/lib/dpkg/status.d/base",
		"/var/lib/dpkg/info/curl:amd64.md5sums",
		"/var/lib/rpm/Packages",
		"/usr/lib/sysimage/rpm/rpmdb.sqlite",
		apkInstalledDB,
		"/var/lib/pacman/local/curl-8.0-1/desc",
	}
	for _, forbiddenPath := range forbiddenPaths {
		t.Run(forbiddenPath, func(t *testing.T) {
			owner := testDebPkg("owner-pkg", "1.0.0", nil, []string{forbiddenPath})
			child := syftPkg.Package{Name: "child-bin", Version: "1.0.0", Type: syftPkg.BinaryPkg, Locations: testLocationSet(forbiddenPath)}
			child.SetID()
			pkgs := FromPackages([]syftPkg.Package{owner, child}, nil, SynthesisConfig{})
			require.Len(t, pkgs, 2)
			for _, p := range pkgs {
				assert.Empty(t, p.RelatedPackages[artifact.OwnershipByFileOverlapRelationship], "forbidden path %q must not create overlap", forbiddenPath)
			}
		})
	}
}
