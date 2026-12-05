package host

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/coredns/caddy"
	"github.com/miekg/dns"
)

func TestLeasePTR(t *testing.T) {
	for _, tc := range []struct{ source, text, ip, want string }{
		{"dnsmasq", "0 aa 192.0.2.1 printer *\n", "192.0.2.1", "printer.lan."},
		{"dnsmasq", "1 aa 192.0.2.1 expired *\n", "192.0.2.1", ""},
		{"odhcpd", "# lan duid 1 laptop -1 1 128 2001:db8::2/128\n", "2001:db8::2", "laptop.lan."},
		{"odhcpd", "192.0.2.1 old.lan\n# lan hw ipv4 old 0 1 32 192.0.2.1/32\n", "192.0.2.1", ""},
		{"isc", `lease 192.0.2.1 { ends never; binding state active; client-hostname "office"; }`, "192.0.2.1", "office.lan."},
		{"isc", `lease 192.0.2.1 { ends never; binding state active; client-hostname "office"; } lease 192.0.2.1 { binding state free; }`, "192.0.2.1", ""},
	} {
		h, err := newLeaseHosts(tc.source)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "leases")
		h.paths = []string{p}
		if err := os.WriteFile(p, []byte(tc.text), 0600); err != nil {
			t.Fatal(err)
		}
		h.refresh()
		rev, _ := dns.ReverseAddr(tc.ip)
		q := new(dns.Msg).SetQuestion(rev, dns.TypePTR)
		m := h.answer(q)
		got := ""
		if m != nil {
			got = m.Answer[0].(*dns.PTR).Ptr
		}
		if got != tc.want {
			t.Errorf("%s %s: got %q want %q", tc.source, tc.ip, got, tc.want)
		}
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		h.refresh()
		if h.answer(q) != nil {
			t.Fatal("removed lease still served")
		}
	}
}

func TestHostConfig(t *testing.T) {
	for _, tc := range []struct{ input, source, suffix string }{
		{"host", "dnsmasq", ".lan"},
		{"host {\n srv odhcpd\n suffix .home.arpa\n}", "odhcpd", ".home.arpa"},
		{"host {\n srv isc\n}", "isc", ".lan"},
		{"host {\n srv unknown\n}", "", ""},
	} {
		h, err := parseConfig(caddy.NewTestController("dns", tc.input))
		if tc.source == "" {
			if err == nil {
				t.Fatal("invalid source accepted")
			}
			continue
		}
		if err != nil || h.source != tc.source || h.suffix != tc.suffix {
			t.Fatalf("%s: %v, %v", tc.input, h, err)
		}
	}
}

func TestForwardMapping(t *testing.T) {
	h, _ := newLeaseHosts("odhcpd")
	h.suffix = ".home.arpa"
	h.publish(parseLeases(h.source, "192.0.2.1 printer.home.arpa printer\n2001:db8::1 printer\n"))
	for _, kind := range []uint16{dns.TypeA, dns.TypeAAAA} {
		q := new(dns.Msg).SetQuestion("printer.home.arpa.", kind)
		if m := h.answer(q); m == nil || len(m.Answer) != 1 || m.Answer[0].Header().Rrtype != kind {
			t.Fatalf("unexpected answer: %v", m)
		}
	}
}
