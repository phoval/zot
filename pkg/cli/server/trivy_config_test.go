package server_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api/config"
	cli "zotregistry.dev/zot/v2/pkg/cli/server"
)

func TestTrivyServerConfig(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("example-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name, trivy string
		valid       bool
	}{
		{"standalone", `{}`, true},
		{"empty server", `{"server": {}}`, true},
		{"remote", fmt.Sprintf(`{"server":{"url":"https://scanner.example","timeout":"8s",
			"tokenFile":%q,"tokenHeader":"X-Scanner-Key"}}`, tokenFile), true},
		{"missing scheme", `{"server":{"url":"scanner.example:4954"}}`, false},
		{"missing host", `{"server":{"url":"https:///scanner"}}`, false},
		{"credentials in URL", `{"server":{"url":"https://user:password@scanner.example"}}`, false},
		{"negative timeout", `{"server":{"url":"https://scanner.example","timeout":"-1s"}}`, false},
		{"missing URL", `{"server":{"timeout":"1s"}}`, false},
		{"missing token file", `{"server":{"url":"https://scanner.example","tokenFile":"/not/a/token"}}`, false},
		{"invalid header", fmt.Sprintf(`{"server":{"url":"http://scanner.example",
			"tokenFile":%q,"tokenHeader":"bad name"}}`, tokenFile), false},
		{"CA over HTTP", `{"server":{"url":"http://scanner.example","caFile":"/ca.pem"}}`, false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			content := fmt.Sprintf(`{"storage":{"rootDirectory":%q},
				"extensions":{"search":{"enable":true,"cve":{"updateInterval":"2h","trivy":%s}}}}`, dir, test.trivy)
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}

			cfg := config.New()
			err := cli.LoadConfiguration(cfg, path)
			if test.valid && err != nil || !test.valid && !errors.Is(err, zerr.ErrBadConfig) {
				t.Fatalf("unexpected validation result: %v", err)
			}

			if !test.valid {
				return
			}

			trivy := cfg.Extensions.Search.CVE.Trivy
			if test.name == "remote" {
				if trivy.DBRepository != "" || trivy.Server.Timeout != 8*time.Second || trivy.Server.TokenFile != tokenFile {
					t.Fatalf("unexpected remote configuration: %+v", trivy.Server)
				}
			} else if trivy.Server.Enabled() || trivy.DBRepository == "" {
				t.Fatal("standalone mode must keep its vulnerability DB default")
			}
		})
	}
}
