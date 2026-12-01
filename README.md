# ipdatum-go

Official zero-dependency Go SDK for [IPDatum](https://www.ipdatum.com) — dual-stack IPv4 & IPv6 geolocation, ASN metadata, VPN/proxy/Tor/cloud detection, reverse & forward DNS, and RDAP/WHOIS intelligence.

Works out of the box on the **free keyless tier (1,000 requests/day)** or with an API key from the [IPDatum Dashboard](https://www.ipdatum.com/dashboard).

## Installation

```bash
go get github.com/ipdatum/ipdatum-go@v1.0.0
```

## Quick Start

```go
package main

import (
	"context"
	"fmt"
	"log"

	ipdatum "github.com/ipdatum/ipdatum-go"
)

func main() {
	client := ipdatum.NewClient() // or ipdatum.NewClient(ipdatum.WithAPIKey("ipd_..."))

	info, err := client.Lookup(context.Background(), "88.198.47.21")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(info.IP, info.Location.Country, info.Security.IsVPN)
}
```

## Batch, ASN, DNS & WHOIS

```go
// Batch up to 100 IPs (browser tool: https://www.ipdatum.com/bulk-ip-lookup)
batch, err := client.Batch(ctx, []string{"8.8.8.8", "2606:4700:4700::1111"})

// ASN metadata & RDAP prefixes
asnInfo, err := client.ASN(ctx, "AS15169")

// Reverse PTR or forward DNS resolution + IP intelligence
dnsInfo, err := client.DNS(ctx, "8.8.8.8")

// RDAP / WHOIS ownership records
whoisInfo, err := client.WHOIS(ctx, "8.8.8.8")
```

## Documentation & Links

- **API Reference:** [https://www.ipdatum.com/docs](https://www.ipdatum.com/docs)
- **Remote MCP Server:** [https://www.ipdatum.com/docs/mcp](https://www.ipdatum.com/docs/mcp)
- **API Keys & Usage:** [https://www.ipdatum.com/dashboard](https://www.ipdatum.com/dashboard)

## License

MIT — see [LICENSE](https://github.com/ipdatum/ipdatum-go/blob/main/LICENSE).
