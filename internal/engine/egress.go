package engine

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/types"
)

var (
	ErrEgressPolicyDenied = errors.New("egress policy denied outbound provider request")
	ErrRedirectBlocked    = errors.New("outbound HTTP redirect blocked fail-closed")
)

// IsLoopbackURL reports whether rawURL targets a local loopback HTTP/HTTPS host
// (localhost, 127.0.0.1, 127.0.0.0/8, or ::1).
func IsLoopbackURL(rawURL string) bool {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// CheckEgressPolicy validates whether an outbound provider call is allowed under policy.
// When policy == nil, any valid configured endpoint is permitted.
func CheckEgressPolicy(policy *config.EgressPolicy, providerName, providerType, rawURL string) error {
	if policy == nil {
		return nil
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return fmt.Errorf("%w: invalid endpoint URL %q", ErrEgressPolicyDenied, rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("%w: unsupported URL scheme %q for provider %q", ErrEgressPolicyDenied, u.Scheme, providerName)
	}

	normType := strings.ToLower(strings.TrimSpace(providerType))
	normName := strings.TrimSpace(providerName)

	if policy.LocalOnly {
		if !IsLoopbackURL(rawURL) {
			return fmt.Errorf("%w: local_only forbids non-loopback endpoint %s for provider %q", ErrEgressPolicyDenied, types.NormalizeEndpointURL(rawURL), normName)
		}
		if normType != config.ProviderTypeOllama && normType != config.ProviderTypeMagpie {
			return fmt.Errorf("%w: local_only forbids provider type %q (%q)", ErrEgressPolicyDenied, providerType, normName)
		}
	}

	if len(policy.AllowedProviders) > 0 {
		matched := false
		for _, allowed := range policy.AllowedProviders {
			a := strings.TrimSpace(allowed)
			if a == "" {
				continue
			}
			if strings.EqualFold(a, normName) || strings.EqualFold(a, normType) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%w: provider %q (type=%s) is not in allowed_providers", ErrEgressPolicyDenied, normName, normType)
		}
	}

	if len(policy.AllowedHosts) > 0 {
		hostname := u.Hostname()
		hostPort := u.Host
		matched := false
		for _, allowed := range policy.AllowedHosts {
			a := strings.TrimSpace(allowed)
			if a == "" {
				continue
			}
			if strings.EqualFold(a, hostname) || strings.EqualFold(a, hostPort) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%w: host %q is not in allowed_hosts", ErrEgressPolicyDenied, hostPort)
		}
	}

	return nil
}

type egressCheckedTransport struct {
	base         http.RoundTripper
	policy       *config.EgressPolicy
	providerName string
	providerType string
}

func (t *egressCheckedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("%w: empty HTTP request URL", ErrEgressPolicyDenied)
	}
	if err := CheckEgressPolicy(t.policy, t.providerName, t.providerType, req.URL.String()); err != nil {
		return nil, err
	}
	return t.base.RoundTrip(req)
}

// NewProviderHTTPClient builds a hardened *http.Client that blocks all 3xx HTTP redirects
// fail-closed via ErrRedirectBlocked and enforces any configured EgressPolicy on every send.
func NewProviderHTTPClient(timeout time.Duration, policy *config.EgressPolicy, providerName, providerType string) *http.Client {
	if timeout <= 0 {
		timeout = 360 * time.Second
	}
	var baseTransport http.RoundTripper = http.DefaultTransport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt != nil {
		cloned := dt.Clone()
		if policy != nil && policy.LocalOnly {
			// Ensure ambient HTTP_PROXY/HTTPS_PROXY never redirects local-only traffic off-box.
			cloned.Proxy = nil
		}
		baseTransport = cloned
	}
	if policy != nil {
		baseTransport = &egressCheckedTransport{
			base:         baseTransport,
			policy:       policy,
			providerName: providerName,
			providerType: providerType,
		}
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: baseTransport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return ErrRedirectBlocked
		},
	}
}
