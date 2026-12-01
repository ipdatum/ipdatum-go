package ipdatum

import "encoding/json"

// IpLocation contains geographic coordinates and city/region/country attribution.
type IpLocation struct {
	City             *string  `json:"city"`
	Region           *string  `json:"region"`
	Country          *string  `json:"country"`
	Area             *string  `json:"area"`
	Latitude         *float64 `json:"latitude"`
	Longitude        *float64 `json:"longitude"`
	ConfidenceLevel  *string  `json:"confidence_level"`
	AccuracyRadiusKm *int     `json:"accuracy_radius_km"`
}

// IpNetwork contains Autonomous System and network classification metadata.
type IpNetwork struct {
	ASN         *int    `json:"asn"`
	Org         *string `json:"org"`
	OrgType     *string `json:"org_type"`
	NetworkType *string `json:"network_type"`
}

// IpSecurity contains proxy, VPN, Tor, cloud, and special-use flags.
type IpSecurity struct {
	IsCloud      bool `json:"is_cloud"`
	IsDatacenter bool `json:"is_datacenter"`
	IsVPN        bool `json:"is_vpn"`
	IsProxy      bool `json:"is_proxy"`
	IsTor        bool `json:"is_tor"`
	IsRelay      bool `json:"is_relay"`
	IsAbuser     bool `json:"is_abuser"`
	IsMobile     bool `json:"is_mobile"`
	IsSatellite  bool `json:"is_satellite"`
	IsAnycast    bool `json:"is_anycast"`
	IsIXP        bool `json:"is_ixp"`
	IsBogon      bool `json:"is_bogon"`
}

// IpLookupResponse represents a single-IP lookup payload from /v1/ip or /v1/ip/{ip}.
type IpLookupResponse struct {
	IP        string     `json:"ip"`
	IPVersion int        `json:"ip_version"`
	Bogon     bool       `json:"bogon"`
	Location  IpLocation `json:"location"`
	Network   IpNetwork  `json:"network"`
	Security  IpSecurity `json:"security"`
}

// BatchResultItem represents either a valid IP lookup or an inline item error in /v1/ip/batch.
type BatchResultItem struct {
	IP        string     `json:"ip"`
	IPVersion int        `json:"ip_version"`
	Bogon     bool       `json:"bogon"`
	Location  IpLocation `json:"location"`
	Network   IpNetwork  `json:"network"`
	Security  IpSecurity `json:"security"`
	Error     *string    `json:"error,omitempty"`
	Message   *string    `json:"message,omitempty"`
}

// IsError reports whether this batch item failed validation or lookup.
func (b BatchResultItem) IsError() bool {
	return b.Error != nil && *b.Error != ""
}

// BatchLookupResponse represents the response returned by POST /v1/ip/batch.
type BatchLookupResponse struct {
	Count   int               `json:"count"`
	Results []BatchResultItem `json:"results"`
}

// AsnLookupResponse represents ASN metadata and raw RDAP returned by GET /v1/asn/{asn}.
type AsnLookupResponse struct {
	ASN     int             `json:"asn"`
	ASLabel string          `json:"as_label"`
	Org     *string         `json:"org"`
	OrgType *string         `json:"org_type"`
	Country *string         `json:"country"`
	RDAP    json.RawMessage `json:"rdap"`
}

// DnsLookupResponse represents reverse PTR or forward hostname DNS intelligence from GET /v1/dns.
type DnsLookupResponse struct {
	Query       string             `json:"query"`
	Mode        string             `json:"mode"`
	PTRName     *string            `json:"ptr_name,omitempty"`
	PTRRecords  []string           `json:"ptr_records,omitempty"`
	IPIntel     *IpLookupResponse  `json:"ip_intel,omitempty"`
	ARecords    []string           `json:"a_records,omitempty"`
	AAAARecords []string           `json:"aaaa_records,omitempty"`
	ResolvedIPs []IpLookupResponse `json:"resolved_ips,omitempty"`
}

// WhoisLookupResponse represents RDAP/WHOIS ownership data from GET /v1/whois/{query}.
type WhoisLookupResponse struct {
	Query     string            `json:"query"`
	QueryType string            `json:"query_type"`
	RDAP      json.RawMessage   `json:"rdap"`
	IPIntel   *IpLookupResponse `json:"ip_intel,omitempty"`
}

// HealthResponse represents the health status from GET /v1/health.
type HealthResponse struct {
	Status    string `json:"status"`
	Service   string `json:"service"`
	DBVersion string `json:"db_version"`
}

// RateLimitInfo stores rate-limit and edge lookup headers from the most recent HTTP response.
type RateLimitInfo struct {
	Limit      *int
	Remaining  *int
	LookupMs   *int
	RetryAfter *int
}
