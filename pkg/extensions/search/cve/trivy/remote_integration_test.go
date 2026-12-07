//go:build search

package trivy //nolint:testpackage // The parity test compares unexported runner reports before filtering into Zot CVEs.

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	trivytypes "github.com/aquasecurity/trivy/pkg/types"

	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage"
)

// TestRemoteTrivyParity uses local Docker archives and a DB snapshot shared
// read-only with each Trivy server started with --skip-db-update.
func TestRemoteTrivyParity(t *testing.T) {
	urls := os.Getenv("ZOT_TRIVY_TEST_URLS")
	if urls == "" {
		t.Skip("set ZOT_TRIVY_TEST_URLS to run against real Trivy servers")
	}

	snapshot := os.Getenv("ZOT_TRIVY_TEST_SNAPSHOT")
	images := os.Getenv("ZOT_TRIVY_TEST_IMAGES")
	if snapshot == "" || images == "" {
		t.Fatal("set ZOT_TRIVY_TEST_SNAPSHOT and ZOT_TRIVY_TEST_IMAGES")
	}

	modes := append([]string{""}, strings.Fields(urls)...)

	for _, image := range []string{"alpine", "debian", "java"} {
		t.Run(image, func(t *testing.T) {
			var (
				standaloneVulns map[parityVulnerability]bool
				standalonePkgs  map[parityPackage]bool
			)

			for _, endpoint := range modes {
				scanner := NewScanner(storage.StoreController{}, nil, &extconf.CVEConfig{
					Trivy: &extconf.TrivyConfig{
						DBRepository: "ghcr.io/aquasecurity/trivy-db",
						Server:       &extconf.TrivyServerConfig{URL: endpoint},
					},
				}, log.NewTestLogger())
				cacheDir := t.TempDir()

				for _, dbDir := range []string{"db", "java-db"} {
					if endpoint != "" && dbDir == "db" {
						continue
					}

					if err := os.Symlink(filepath.Join(snapshot, dbDir), filepath.Join(cacheDir, dbDir)); err != nil {
						t.Fatal(err)
					}
				}

				opts := getNewScanOptions(cacheDir, nil, nil, scanner.vulnSeveritySources, "", true,
					getTrivyScanTuning(&extconf.TrivyConfig{}, scanner.log))
				opts.Input = filepath.Join(images, image+".tar")
				opts.Target = opts.Input

				ctx, cancel := scanner.sharedScanContext(context.Background())
				report, _, err := scanner.runTrivy(ctx, *opts)
				cancel()
				if err != nil {
					t.Fatalf("scan through %q: %v", endpoint, err)
				}

				vulns, packages := parityReport(report)
				if endpoint == "" {
					standaloneVulns, standalonePkgs = vulns, packages
					if len(vulns) == 0 || len(packages) == 0 {
						t.Fatal("expected vulnerabilities and package inventory in the standalone scan")
					}
					if image == "java" {
						jarDetected := false
						for pkg := range packages {
							jarDetected = jarDetected || strings.Contains(pkg.name, "tomcat-embed-websocket")
						}
						if !jarDetected {
							t.Fatal("expected the Tomcat JAR in the Java image package inventory")
						}
					}

					continue
				}

				if !reflect.DeepEqual(vulns, standaloneVulns) || !reflect.DeepEqual(packages, standalonePkgs) {
					t.Errorf("%s differs from standalone: vulnerabilities %d vs %d, packages %d vs %d",
						endpoint, len(vulns), len(standaloneVulns), len(packages), len(standalonePkgs))
				}
				if _, err := os.Stat(filepath.Join(cacheDir, "db")); !os.IsNotExist(err) {
					t.Fatalf("remote scan created a local vulnerability database: %v", err)
				}

				t.Logf("%s: %d vulnerability/package matches, %d package entries", endpoint, len(vulns), len(packages))
			}
		})
	}
}

type parityVulnerability struct {
	id, name, path, installed, fixed, severity string
}

type parityPackage struct {
	name, path, version string
}

func parityReport(report trivytypes.Report) (map[parityVulnerability]bool, map[parityPackage]bool) {
	vulns := make(map[parityVulnerability]bool)
	packages := make(map[parityPackage]bool)

	for _, result := range report.Results {
		for _, vuln := range result.Vulnerabilities {
			vulns[parityVulnerability{
				vuln.VulnerabilityID, vuln.PkgName, vuln.PkgPath, vuln.InstalledVersion, vuln.FixedVersion, vuln.Severity,
			}] = true
		}

		for _, pkg := range result.Packages {
			packages[parityPackage{pkg.Name, pkg.FilePath, pkg.Version}] = true
		}
	}

	return vulns, packages
}
