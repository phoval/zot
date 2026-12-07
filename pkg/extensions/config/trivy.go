package config

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"golang.org/x/net/http/httpguts"
)

var errTrivyServerConfig = errors.New("invalid Trivy server configuration")

func (server *TrivyServerConfig) Enabled() bool {
	return server != nil && server.URL != ""
}

func (server *TrivyServerConfig) Validate() error {
	if server == nil || *server == (TrivyServerConfig{}) {
		return nil
	}

	endpoint, err := url.Parse(server.URL)
	if err != nil || endpoint.Hostname() == "" || (endpoint.Scheme != "http" && endpoint.Scheme != "https") ||
		endpoint.User != nil || endpoint.RawQuery != "" || endpoint.ForceQuery || strings.Contains(server.URL, "#") {
		return fmt.Errorf("%w: URL must be absolute HTTP(S) without credentials, query, or fragment", errTrivyServerConfig)
	}

	if server.Timeout < 0 {
		return fmt.Errorf("%w: timeout must be positive", errTrivyServerConfig)
	}

	if server.TokenHeader != "" && (server.TokenFile == "" || !httpguts.ValidHeaderFieldName(server.TokenHeader)) {
		return fmt.Errorf("%w: tokenHeader requires a tokenFile and a valid HTTP header name", errTrivyServerConfig)
	}

	if server.CAFile != "" && endpoint.Scheme != "https" {
		return fmt.Errorf("%w: caFile requires HTTPS", errTrivyServerConfig)
	}

	if _, err := server.ReadToken(); err != nil {
		return err
	}

	_, err = server.RootCAs()

	return err
}

func (server *TrivyServerConfig) ReadToken() (string, error) {
	if server.TokenFile == "" {
		return "", nil
	}

	content, err := os.ReadFile(server.TokenFile)
	if err != nil {
		return "", fmt.Errorf("%w: cannot read tokenFile", errTrivyServerConfig)
	}

	token := strings.TrimSpace(string(content))
	if token == "" || !httpguts.ValidHeaderFieldValue(token) {
		return "", fmt.Errorf("%w: tokenFile must contain one non-empty HTTP header value", errTrivyServerConfig)
	}

	return token, nil
}

func (server *TrivyServerConfig) RootCAs() (*x509.CertPool, error) {
	if server.CAFile == "" {
		return nil, nil //nolint:nilnil // A nil pool tells the TLS transport to use the default system roots.
	}

	pem, err := os.ReadFile(server.CAFile)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot read caFile", errTrivyServerConfig)
	}

	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}

	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%w: caFile must contain a PEM certificate", errTrivyServerConfig)
	}

	return roots, nil
}
