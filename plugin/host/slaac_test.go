package host

import (
	"net/netip"
	"testing"
	"time"

	"github.com/coredns/caddy"
)

func TestSLAACCandidates(t *testing.T) {
	for _, tc := range []struct{ source, text string }{
		{"dnsmasq", "0 00:11:22:33:44:55 192.0.2.2 client *\n"},
		{"odhcpd", "# lan 00:11:22:33:44:55 ipv4 client -1 1 32 192.0.2.2/32\n"},
		{"isc", `lease 192.0.2.2 { ends never; binding state active; hardware ethernet 00:11:22:33:44:55; client-hostname "client"; }`},
	} {
		t.Run(tc.source, func(t *testing.T) {
			devs := []slaacDevice{{"lan", []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}, []netip.Prefix{netip.MustParsePrefix("2001:db8:1::1/64"), netip.MustParsePrefix("fe80::1/64")}}, {"wan", []netip.Prefix{netip.MustParsePrefix("198.51.100.1/24")}, []netip.Prefix{netip.MustParsePrefix("2001:db8:2::1/64")}}}
			cs := candidates(parseLeases(tc.source, tc.text), devs, time.Now())
			if len(cs) != 1 || cs[0].addr.String() != "2001:db8:1:0:211:22ff:fe33:4455" || cs[0].device != "lan" {
				t.Fatalf("unexpected candidates: %+v", cs)
			}
			p := cs[0].addr.String() + " dev lan lladdr "
			if !reachableNeighbor(p+"00:11:22:33:44:55 REACHABLE", cs[0]) || reachableNeighbor(p+"00:11:22:33:44:55 STALE", cs[0]) || reachableNeighbor(p+"00:11:22:33:44:56 REACHABLE", cs[0]) {
				t.Fatal("incorrect neighbor validation")
			}
		})
	}
}

func TestSLAACConfig(t *testing.T) {
	h, err := parseConfig(caddy.NewTestController("dns", "host"))
	if err != nil || h.slaac || h.interval != time.Minute {
		t.Fatalf("default config: %v, %v", h, err)
	}
	h, err = parseConfig(caddy.NewTestController("dns", "host {\n slaac\n interval 2m\n}\n"))
	if err != nil || !h.slaac || h.interval != 2*time.Minute {
		t.Fatalf("explicit config: %v, %v", h, err)
	}
	for _, opt := range []string{"slaac yes", "interval 0s", "interval -1s", "interval oops"} {
		if _, err := parseConfig(caddy.NewTestController("dns", "host {\n "+opt+"\n}\n")); err == nil {
			t.Errorf("accepted %s", opt)
		}
	}
}
