package trivy

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/aquasecurity/trivy/pkg/flag"
	xhttp "github.com/aquasecurity/trivy/pkg/x/http"
)

const defaultServerTimeout = 5 * time.Minute

var errTrivyServerHTTP = errors.New("Trivy server HTTP error")

func (scanner Scanner) sharedScanContext(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx = context.WithoutCancel(ctx)
	if scanner.server.Enabled() {
		return context.WithTimeout(ctx, cmp.Or(scanner.server.Timeout, defaultServerTimeout))
	}

	return ctx, func() {}
}

func (scanner Scanner) configureRemote(opts *flag.Options) error {
	token, err := scanner.server.ReadToken()
	if err != nil {
		return err
	}

	roots, err := scanner.server.RootCAs()
	if err != nil {
		return err
	}

	opts.ServerAddr = strings.TrimRight(scanner.server.URL, "/")
	opts.Timeout = cmp.Or(scanner.server.Timeout, defaultServerTimeout)
	opts.CACerts = roots

	if token != "" {
		opts.CustomHeaders = make(http.Header)
		opts.CustomHeaders.Set(cmp.Or(scanner.server.TokenHeader, flag.DefaultTokenHeader), token)
	}

	return nil
}

type trivyTransport struct {
	xhttp.Transport

	wrap func(http.RoundTripper) http.RoundTripper
}

func (transport trivyTransport) Build(opts ...xhttp.TransportOption) http.RoundTripper {
	return transport.wrap(transport.Transport.Build(opts...))
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func remoteTransport(opts flag.Options) xhttp.Transport {
	return trivyTransport{
		Transport: xhttp.NewTransport(xhttp.Options{CACerts: opts.CACerts, Timeout: opts.Timeout}),
		wrap: func(inner http.RoundTripper) http.RoundTripper {
			return roundTripFunc(func(req *http.Request) (*http.Response, error) {
				resp, err := inner.RoundTrip(req)
				if err != nil {
					return resp, err
				}

				// Twirp disables redirects itself. Trivy's separate /version request
				// uses an ordinary HTTP client, which would forward custom headers.
				// Discard error bodies from authenticated endpoints before Trivy logs them.
				if resp.StatusCode >= http.StatusMultipleChoices {
					_ = resp.Body.Close()

					return nil, fmt.Errorf("%w: status %d", errTrivyServerHTTP, resp.StatusCode)
				}

				return resp, nil
			})
		},
	}
}

func (scanner Scanner) remoteJavaUpdate(ctx context.Context) error {
	if scanner.javaDBRepositoryRef == nil {
		return nil
	}

	ctx, cancel := context.WithTimeout(ctx, cmp.Or(scanner.server.Timeout, defaultServerTimeout))
	defer cancel()

	// Trivy's current Java updater uses context.Background, including for OCI
	// requests. Bind those requests to this update's deadline.
	base := xhttp.NewTransport(xhttp.Options{})
	xhttp.SetDefaultTransport(trivyTransport{
		Transport: base,
		wrap: func(inner http.RoundTripper) http.RoundTripper {
			return roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return inner.RoundTrip(req.WithContext(ctx))
			})
		},
	})
	defer xhttp.SetDefaultTransport(base)

	var updateErr error

	if store := scanner.storeController.DefaultStore; store != nil {
		updateErr = scanner.updateDB(ctx, path.Join(store.RootDir(), "_trivy"))
	}

	for _, store := range scanner.storeController.SubStore {
		updateErr = errors.Join(updateErr, scanner.updateDB(ctx, path.Join(store.RootDir(), "_trivy")))
	}

	return updateErr
}
