package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"

	"github.com/Aycan214/vulngo/internal/scanner"
	"github.com/Aycan214/vulngo/internal/version"
)

var (
	rdapIPURL    = "https://rdap.org/ip/"
	cloudNetwork = regexp.MustCompile(`(?i)digitalocean|amazon|aws|google|microsoft|azure|hetzner|ovh|linode|akamai|vultr|oracle|scaleway|contabo|alibaba|tencent|ibm|upcloud|ionos`)
	cdnNetwork   = regexp.MustCompile(`(?i)cloudflare|akamai|fastly|incapsula|imperva|sucuri|stackpath|cdn77|bunny|edgecast|limelight|cloudfront`)
)

// serverCountry looks up the country and network of the server's IP address
// (RDAP). Behind a CDN only the edge is visible, which the finding says.
func serverCountry(ctx context.Context, t *scanner.Target, main *scanner.Response) (scanner.Finding, bool) {
	host := strings.ToLower(t.URL.Hostname())
	if isLocalHost(host) {
		return scanner.Finding{}, false
	}
	ip := ""
	if isIPAddress(host) {
		ip = host
	} else if pinned, ok := t.ResolveMap()[hostPort(t)]; ok {
		ip = pinned
	} else if addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host); err == nil {
		for _, a := range addrs {
			if a.IP.To4() != nil || ip == "" {
				ip = a.IP.String()
			}
		}
	}
	if ip == "" {
		return scanner.Finding{}, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rdapIPURL+ip, nil)
	if err != nil {
		return scanner.Finding{}, false
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "vulngo/"+version.String())
	resp, err := rdapClient.Do(req)
	if err != nil {
		return scanner.Finding{}, false
	}
	defer resp.Body.Close()
	var doc rdapIP
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc) != nil {
		return scanner.Finding{}, false
	}
	// ARIN (North America) leaves the top-level country empty: the
	// registrant's address in the entities carries it.
	org, orgCountry := doc.registrant()
	country := doc.Country
	if country == "" {
		country = orgCountry
	}
	if country == "" && doc.Name == "" && org == "" {
		return scanner.Finding{}, false
	}
	network := doc.Name
	if org != "" && !strings.EqualFold(org, doc.Name) {
		network = strings.TrimSpace(doc.Name + ", " + org)
		network = strings.TrimPrefix(network, ", ")
	}
	cdn := cdnNetwork.MatchString(network) || strings.EqualFold(main.Header.Get("Server"), "cloudflare") || main.Header.Get("Cf-Ray") != "" ||
		main.Header.Get("X-Amz-Cf-Id") != "" || strings.Contains(strings.ToLower(main.Header.Get("Via")), "varnish")
	ev := fmt.Sprintf("%s is registered in %s (network %s)", ip, orUnknown(country), orUnknown(network))
	switch {
	case cdn:
		ev += "; the site is behind a CDN, so this is the CDN's edge and the origin server's location is not visible"
	case cloudNetwork.MatchString(network):
		ev += "; a cloud provider registers its addresses in its home country, but the server can be in any of its regions: check the region in the provider's console"
	}
	return scanner.NewFinding(ruleServerCountry, main.URL, ev, ""), true
}

func orUnknown(s string) string {
	if strings.TrimSpace(s) == "" {
		return "unknown"
	}
	return s
}

// hostPort is the target's host:port with the scheme's default port filled in,
// the form --resolve pins use.
func hostPort(t *scanner.Target) string {
	if t.URL.Port() != "" {
		return t.URL.Host
	}
	if t.URL.Scheme == "https" {
		return t.URL.Hostname() + ":443"
	}
	return t.URL.Hostname() + ":80"
}

// rdapIP is the part of an RDAP IP network answer vulngo reads.
type rdapIP struct {
	Country  string       `json:"country"`
	Name     string       `json:"name"`
	Entities []rdapEntity `json:"entities"`
}

type rdapEntity struct {
	Roles      []string     `json:"roles"`
	VCardArray []any        `json:"vcardArray"`
	Entities   []rdapEntity `json:"entities"`
}

// registrant returns the registrant organisation's name and country from
// its vCard (the last line of the address label, or its country field).
func (d rdapIP) registrant() (name, country string) {
	for _, e := range d.Entities {
		if !slicesContainsFold(e.Roles, "registrant") {
			continue
		}
		if len(e.VCardArray) < 2 {
			continue
		}
		props, _ := e.VCardArray[1].([]any)
		for _, p := range props {
			prop, _ := p.([]any)
			if len(prop) < 4 {
				continue
			}
			key, _ := prop[0].(string)
			switch key {
			case "fn":
				name, _ = prop[3].(string)
			case "adr":
				if parts, ok := prop[3].([]any); ok && len(parts) == 7 {
					country, _ = parts[6].(string)
				}
				if params, ok := prop[1].(map[string]any); ok && country == "" {
					if label, ok := params["label"].(string); ok {
						lines := strings.Split(strings.TrimSpace(label), "\n")
						country = strings.TrimSpace(lines[len(lines)-1])
					}
				}
			}
		}
		return name, country
	}
	return "", ""
}

func slicesContainsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}
