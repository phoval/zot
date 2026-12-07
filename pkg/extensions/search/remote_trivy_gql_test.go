//go:build search

package search_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	rpcCache "github.com/aquasecurity/trivy/rpc/cache"
	rpcCommon "github.com/aquasecurity/trivy/rpc/common"
	rpcScanner "github.com/aquasecurity/trivy/rpc/scanner"
	"google.golang.org/protobuf/proto"
	"gopkg.in/resty.v1"

	"zotregistry.dev/zot/v2/pkg/api"
	"zotregistry.dev/zot/v2/pkg/api/config"
	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	test "zotregistry.dev/zot/v2/pkg/test/common"
	testimage "zotregistry.dev/zot/v2/pkg/test/image-utils"
)

func TestRemoteTrivyGraphQLMultiarchSubpath(t *testing.T) {
	var (
		available atomic.Bool
		scans     atomic.Int32
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !available.Load() {
			http.Error(w, "scanner unavailable", http.StatusInternalServerError)

			return
		}

		var reply proto.Message
		switch {
		case strings.HasSuffix(req.URL.Path, "/MissingBlobs"):
			reply = &rpcCache.MissingBlobsResponse{}
		case strings.HasSuffix(req.URL.Path, "/Scan"):
			scans.Add(1)
			reply = &rpcScanner.ScanResponse{Results: []*rpcScanner.Result{{Vulnerabilities: []*rpcCommon.Vulnerability{{
				VulnerabilityId: "CVE-2000-0001", PkgName: "example", InstalledVersion: "1",
				Severity: rpcCommon.Severity_HIGH,
			}}}}}
		case req.URL.Path == "/version":
			_, _ = w.Write([]byte(`{"Version":"test"}`))

			return
		default:
			http.NotFound(w, req)

			return
		}

		encoded, err := proto.Marshal(reply)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)

			return
		}
		w.Header().Set("Content-Type", "application/protobuf")
		_, _ = w.Write(encoded)
	}))
	defer server.Close()

	cfg := config.New()
	cfg.HTTP.Port = "0"
	cfg.Storage.RootDirectory = t.TempDir()
	cfg.Storage.SubPaths = map[string]config.StorageConfig{"/a": {RootDirectory: t.TempDir()}}
	enable := true
	cfg.Extensions = &extconf.ExtensionConfig{Search: &extconf.SearchConfig{
		CVE: &extconf.CVEConfig{UpdateInterval: 2 * time.Hour, Trivy: &extconf.TrivyConfig{
			Server: &extconf.TrivyServerConfig{URL: server.URL, Timeout: 5 * time.Second},
		}},
	}}
	cfg.Extensions.Search.Enable = &enable

	manager := test.NewControllerManager(api.NewController(cfg))
	base := manager.StartAndWait()
	defer manager.StopServer()

	index := testimage.CreateMultiarchWith().RandomImages(2).Build()
	if err := testimage.UploadMultiarchImage(index, base, "a/test", "latest"); err != nil {
		t.Fatal(err)
	}

	client := resty.New().SetTimeout(15 * time.Second)
	pull, err := client.R().SetHeader("Accept", index.Index.MediaType).Get(base + "/v2/a/test/manifests/latest")
	if err != nil || pull.StatusCode() != http.StatusOK {
		t.Fatalf("registry pull during scanner outage failed: %v (%v)", pull, err)
	}

	query := url.QueryEscape(`{CVEListForImage(image:"a/test:latest"){CVEList{Id}}}`)
	endpoint := fmt.Sprintf("%s%s?query=%s", base, graphqlQueryPrefix, query)
	failed, err := client.R().Get(endpoint)
	if err != nil || !strings.Contains(failed.String(), "remote Trivy scan") {
		t.Fatalf("expected a GraphQL scan error, got %v (%v)", failed, err)
	}

	available.Store(true)
	success, err := client.R().Get(endpoint)
	if err != nil || !strings.Contains(success.String(), "CVE-2000-0001") ||
		strings.Contains(success.String(), `"errors"`) {
		t.Fatalf("expected GraphQL CVE results after recovery, got %v (%v)", success, err)
	}
	if scans.Load() != 2 {
		t.Fatalf("expected a scan for both index children, got %d", scans.Load())
	}
}
