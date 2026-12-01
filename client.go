package ipdatum

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultBaseURL is the production IPDatum API base URL.
	DefaultBaseURL = "https://api.ipdatum.com"
	// DefaultTimeout is the default HTTP request timeout.
	DefaultTimeout = 10 * time.Second
	// SDKVersion is the semantic version of this Go module.
	SDKVersion = "v1.0.0"
)

// Client is a thread-safe IPDatum API client.
type Client struct {
	apiKey     string
	baseURL    string
	httpClient *http.Client
	userAgent  string

	mu            sync.RWMutex
	lastRateLimit *RateLimitInfo
}

// Option configures a Client created via NewClient.
type Option func(*Client)

// WithAPIKey sets the Bearer API key. Omit to use the free keyless tier (1,000 req/day).
func WithAPIKey(key string) Option {
	return func(c *Client) {
		c.apiKey = strings.TrimSpace(key)
	}
}

// WithBaseURL overrides the API base URL (default: https://api.ipdatum.com).
func WithBaseURL(baseURL string) Option {
	return func(c *Client) {
		trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
		if trimmed != "" {
			c.baseURL = trimmed
		}
	}
}

// WithHTTPClient supplies a custom *http.Client.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithTimeout configures the default client timeout (default: 10s).
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.httpClient.Timeout = d
		}
	}
}

// WithUserAgent overrides the HTTP User-Agent header sent on API requests.
func WithUserAgent(ua string) Option {
	return func(c *Client) {
		if strings.TrimSpace(ua) != "" {
			c.userAgent = ua
		}
	}
}

// NewClient constructs a new Client with safe timeouts and optional configuration.
func NewClient(opts ...Option) *Client {
	c := &Client{
		baseURL:    DefaultBaseURL,
		httpClient: &http.Client{Timeout: DefaultTimeout},
		userAgent:  "ipdatum-go/" + SDKVersion,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// LastRateLimit returns the rate-limit metadata captured on the latest HTTP response.
func (c *Client) LastRateLimit() *RateLimitInfo {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.lastRateLimit == nil {
		return nil
	}
	cp := *c.lastRateLimit
	return &cp
}

// Lookup queries geolocation, ASN, and security flags for ip (or the caller's IP if empty).
func (c *Client) Lookup(ctx context.Context, ip string) (*IpLookupResponse, error) {
	trimmed := strings.TrimSpace(ip)
	path := "/v1/ip"
	if trimmed != "" {
		esc, err := validatePathValue(trimmed, "ip")
		if err != nil {
			return nil, err
		}
		path = "/v1/ip/" + esc
	}
	var out IpLookupResponse
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Batch looks up between 1 and 100 IPv4/IPv6 addresses in a single request.
func (c *Client) Batch(ctx context.Context, ips []string) (*BatchLookupResponse, error) {
	if len(ips) == 0 || len(ips) > 100 {
		return nil, &APIError{
			Code:    "invalid_batch_size",
			Message: "Batch requires between 1 and 100 IP addresses",
		}
	}
	var out BatchLookupResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/ip/batch", map[string][]string{"ips": ips}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ASN fetches metadata and RDAP details for an Autonomous System ("15169" or "AS15169").
func (c *Client) ASN(ctx context.Context, asn string) (*AsnLookupResponse, error) {
	esc, err := validatePathValue(asn, "asn")
	if err != nil {
		return nil, err
	}
	var out AsnLookupResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/asn/"+esc, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DNS performs reverse PTR (for an IP) or forward A/AAAA DNS + IP intelligence resolution.
func (c *Client) DNS(ctx context.Context, query string) (*DnsLookupResponse, error) {
	trimmed := strings.TrimSpace(query)
	if trimmed == "" {
		return nil, &APIError{Code: "invalid_input", Message: "DNS query must not be empty"}
	}
	var out DnsLookupResponse
	err := c.doJSON(ctx, http.MethodGet, "/v1/dns?q="+url.QueryEscape(trimmed), nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// WHOIS fetches live RDAP/WHOIS registration details for an IP, ASN, or domain.
func (c *Client) WHOIS(ctx context.Context, query string) (*WhoisLookupResponse, error) {
	esc, err := validatePathValue(query, "whois query")
	if err != nil {
		return nil, err
	}
	var out WhoisLookupResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/whois/"+esc, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Health verifies service health and active database version.
func (c *Client) Health(ctx context.Context) (*HealthResponse, error) {
	var out HealthResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/health", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func validatePathValue(raw string, label string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", &APIError{Code: "invalid_input", Message: label + " must not be empty"}
	}
	for _, bad := range []string{"/", "\\", "..", "%", "?", "#"} {
		if strings.Contains(trimmed, bad) {
			return "", &APIError{
				Code:    "invalid_input",
				Message: label + " contains invalid path characters",
			}
		}
	}
	return url.PathEscape(trimmed), nil
}

func parseIntHeader(h http.Header, name string) *int {
	v := strings.TrimSpace(h.Get(name))
	if v == "" {
		return nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return nil
	}
	return &n
}

func parseRetryAfter(h http.Header) *int {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return nil
	}
	if n, err := strconv.Atoi(v); err == nil {
		return &n
	}
	if t, err := http.ParseTime(v); err == nil {
		secs := int(math.Ceil(time.Until(t).Seconds()))
		if secs < 0 {
			secs = 0
		}
		return &secs
	}
	return nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any, dst any) error {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return &APIError{Code: "request_error", Message: err.Error()}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return &APIError{Code: "network_error", Message: err.Error()}
	}
	defer resp.Body.Close()

	rl := RateLimitInfo{
		Limit:      parseIntHeader(resp.Header, "X-RateLimit-Limit"),
		Remaining:  parseIntHeader(resp.Header, "X-RateLimit-Remaining"),
		LookupMs:   parseIntHeader(resp.Header, "X-Lookup-Ms"),
		RetryAfter: parseRetryAfter(resp.Header),
	}
	c.mu.Lock()
	c.lastRateLimit = &rl
	c.mu.Unlock()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return &APIError{Status: resp.StatusCode, Code: "read_error", Message: err.Error()}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		code := "http_" + strconv.Itoa(resp.StatusCode)
		msg := "IPDatum API error (" + strconv.Itoa(resp.StatusCode) + ")"
		var parsed struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &parsed) == nil {
			if parsed.Error != "" {
				code = parsed.Error
			}
			if parsed.Message != "" {
				msg = parsed.Message
			}
		}
		return &APIError{
			Status:     resp.StatusCode,
			Code:       code,
			Message:    msg,
			RetryAfter: rl.RetryAfter,
			Body:       string(raw),
		}
	}

	if err := json.Unmarshal(raw, dst); err != nil {
		return &APIError{
			Status:  resp.StatusCode,
			Code:    "invalid_json",
			Message: err.Error(),
			Body:    string(raw),
		}
	}
	return nil
}
