//go:build search

package trivy //nolint:testpackage // Tests exercise the scanner's internal cache and RPC options.

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	rpcCache "github.com/aquasecurity/trivy/rpc/cache"
	rpcCommon "github.com/aquasecurity/trivy/rpc/common"
	rpcScanner "github.com/aquasecurity/trivy/rpc/scanner"
	godigest "github.com/opencontainers/go-digest"

	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	testimage "zotregistry.dev/zot/v2/pkg/test/image-utils"
)

type cachedRemoteLayers struct {
	rpcCache.Cache
}

func (cachedRemoteLayers) MissingBlobs(context.Context, *rpcCache.MissingBlobsRequest,
) (*rpcCache.MissingBlobsResponse, error) {
	return &rpcCache.MissingBlobsResponse{}, nil
}

type remoteScanService struct {
	scans atomic.Int32
}

var errTestSeveritySources = errors.New("unexpected severity sources")

func (service *remoteScanService) Scan(_ context.Context, req *rpcScanner.ScanRequest,
) (*rpcScanner.ScanResponse, error) {
	service.scans.Add(1)

	if len(req.Options.VulnSeveritySources) != 1 || req.Options.VulnSeveritySources[0] != "nvd" {
		return nil, errTestSeveritySources
	}

	return &rpcScanner.ScanResponse{Results: []*rpcScanner.Result{{
		Target:   "package database",
		Packages: []*rpcCommon.Package{{Name: "example", Version: "1.0"}},
		Vulnerabilities: []*rpcCommon.Vulnerability{{
			VulnerabilityId: "CVE-2000-0001", PkgName: "example", PkgPath: "path/to/package",
			InstalledVersion: "1.0", FixedVersion: "2.0", Severity: rpcCommon.Severity_HIGH,
		}},
	}}}, nil
}

func testTrivyRPC(service rpcScanner.Scanner) http.Handler {
	mux := http.NewServeMux()
	scannerServer := rpcScanner.NewScannerServer(service)
	cacheServer := rpcCache.NewCacheServer(cachedRemoteLayers{})
	mux.Handle(scannerServer.PathPrefix(), scannerServer)
	mux.Handle(cacheServer.PathPrefix(), cacheServer)
	mux.HandleFunc("/version", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"Version":"test"}`))
	})

	return mux
}

func remoteTestImage(t *testing.T, server *extconf.TrivyServerConfig, sbom bool) (*Scanner, string) {
	t.Helper()

	logger := log.NewTestLogger()
	store := local.NewImageStore(t.TempDir(), false, false, logger,
		monitoring.NewNopMetricServer(), nil, nil, nil, nil)
	stores := storage.StoreController{DefaultStore: store}
	image := testimage.CreateDefaultImage()
	if err := testimage.WriteImageToFileSystem(image, "image", "latest", stores); err != nil {
		t.Fatal(err)
	}

	scanner := NewScanner(stores, nil, &extconf.CVEConfig{Trivy: &extconf.TrivyConfig{
		Server: server, VulnSeveritySources: []string{"nvd"}, SBOM: &extconf.SBOMConfig{Enable: sbom},
	}}, logger)

	return scanner, image.DigestStr()
}

func TestRemoteTrivyTLSAuthenticationCacheAndSBOM(t *testing.T) {
	service := &remoteScanService{}
	rpc := testTrivyRPC(service)

	var (
		versionRequests    atomic.Int32
		redirectedRequests atomic.Int32
	)

	redirect := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		redirectedRequests.Add(1)
	}))
	defer redirect.Close()

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("X-Scanner-Key") != "test-token" {
			http.Error(w, "authentication failed", http.StatusUnauthorized)

			return
		}

		if req.URL.Path == "/version" {
			versionRequests.Add(1)
			http.Redirect(w, req, redirect.URL, http.StatusTemporaryRedirect)

			return
		}

		rpc.ServeHTTP(w, req)
	}))
	defer server.Close()

	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	tokenFile := filepath.Join(dir, "token")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caFile, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenFile, []byte("wrong-token"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &extconf.TrivyServerConfig{
		URL: server.URL, CAFile: caFile, TokenFile: tokenFile, TokenHeader: http.CanonicalHeaderKey("X-Scanner-Key"),
	}
	scanner, digest := remoteTestImage(t, cfg, true)
	ctx := context.Background()

	if _, _, err := scanner.scanManifest(ctx, "image", digest); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected authentication error, got %v", err)
	}
	if err := os.WriteFile(tokenFile, []byte("test-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var waiters sync.WaitGroup
	for range 8 {
		waiters.Go(func() {
			cves, _, err := scanner.scanManifest(ctx, "image", digest)
			if err != nil {
				t.Error(err)

				return
			}
			cve := cves["CVE-2000-0001"]
			if len(cve.PackageList) != 1 || cve.PackageList[0].PackagePath != "path/to/package" {
				t.Errorf("missing vulnerability package metadata: %+v", cve)
			}
		})
	}
	waiters.Wait()

	if got := service.scans.Load(); got != 1 {
		t.Fatalf("got %d scans for one digest", got)
	}

	if versionRequests.Load() != 1 || redirectedRequests.Load() != 0 {
		t.Fatal("the authenticated version request was missing or followed a redirect")
	}

	store := scanner.storeController.DefaultStore
	referrers, err := store.GetReferrers("image", godigest.Digest(digest), []string{defaultSBOMArtifactType})
	if err != nil || len(referrers.Manifests) != 1 {
		t.Fatalf("expected one SBOM referrer, got %v (%v)", referrers, err)
	}

	if err := scanner.UpdateDB(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(store.RootDir(), "_trivy", "db")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("remote refresh created a local vulnerability database: %v", err)
	}
	if _, cached, err := scanner.scanManifest(ctx, "image", digest); err != nil || cached || service.scans.Load() != 2 {
		t.Fatalf("cache refresh did not trigger a new scan, cached=%v, err=%v", cached, err)
	}
}

func TestRemoteTrivyTimeoutAndRestart(t *testing.T) {
	service := &remoteScanService{}
	started := make(chan struct{})
	stopped := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		_, _ = io.Copy(io.Discard, req.Body)
		close(started)
		select {
		case <-req.Context().Done():
			close(stopped)
		case <-release:
		}
	}))
	defer server.Close()
	defer close(release)

	scanner, digest := remoteTestImage(t, &extconf.TrivyServerConfig{URL: server.URL, Timeout: time.Second}, false)
	result := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		_, _, err := scanner.scanManifest(ctx, "image", digest)
		result <- err
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("scan never reached the remote server")
	}

	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("waiter did not observe cancellation: %v", err)
	}

	_, _, err := scanner.scanManifest(context.Background(), "image", digest)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("shared scan did not time out: %v", err)
	}
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("scan deadline did not close the remote request")
	}

	addr := server.Listener.Addr().String()
	server.Close()
	if _, _, err := scanner.scanManifest(context.Background(), "image", digest); err == nil {
		t.Fatal("unavailable server returned scan success")
	}

	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}

	restarted := httptest.NewUnstartedServer(testTrivyRPC(service))
	_ = restarted.Listener.Close()
	restarted.Listener = listener
	restarted.Start()
	defer restarted.Close()

	if cves, _, err := scanner.scanManifest(context.Background(), "image", digest); err != nil || len(cves) != 1 {
		t.Fatalf("scan did not recover after restart: %v (%v)", cves, err)
	}
}
