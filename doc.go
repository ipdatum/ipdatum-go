// Package ipdatum provides the official zero-dependency Go client for the IPDatum API
// (https://www.ipdatum.com).
//
// Supported endpoints:
//   - Single IP lookup (caller IP or specified IPv4/IPv6): Lookup
//   - Batch lookup (up to 100 IPs): Batch
//   - ASN & RDAP lookup: ASN
//   - Reverse PTR & forward DNS + IP intelligence: DNS
//   - Live RDAP / WHOIS lookup: WHOIS
//   - Service health check: Health
//
// Full API documentation: https://www.ipdatum.com/docs
// Remote MCP server: https://www.ipdatum.com/docs/mcp
// API keys & usage dashboard: https://www.ipdatum.com/dashboard
package ipdatum
