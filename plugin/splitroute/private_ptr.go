package splitroute

import (
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// RFC 6303 section 4 lists reverse DNS zones, including their apexes.
// In particular the IPv6 ULA zone is fd00::/8, not fc00::/7.
var localReverseZones = func() []string {
	zones := []string{
		"10.in-addr.arpa.", "168.192.in-addr.arpa.",
		"0.in-addr.arpa.", "127.in-addr.arpa.", "254.169.in-addr.arpa.",
		"2.0.192.in-addr.arpa.", "100.51.198.in-addr.arpa.", "113.0.203.in-addr.arpa.",
		"255.255.255.255.in-addr.arpa.",
		"d.f.ip6.arpa.", "8.e.f.ip6.arpa.", "9.e.f.ip6.arpa.", "a.e.f.ip6.arpa.", "b.e.f.ip6.arpa.",
		"8.b.d.0.1.0.0.2.ip6.arpa.",
	}
	for octet := 16; octet <= 31; octet++ {
		zones = append(zones, strconv.Itoa(octet)+".172.in-addr.arpa.")
	}
	for _, address := range []string{"::", "::1"} {
		zone, _ := dns.ReverseAddr(address)
		zones = append(zones, zone)
	}
	return zones
}()

func privatePTR(name string) bool {
	name = strings.ToLower(dns.Fqdn(name))
	for _, zone := range localReverseZones {
		if name == zone || strings.HasSuffix(name, "."+zone) {
			return true
		}
	}
	return false
}
