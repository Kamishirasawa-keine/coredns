package host

import (
	"context"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

type lease struct {
	ip      net.IP
	mac     net.HardwareAddr
	name    string
	expires time.Time
}
type leaseHosts struct {
	source   string
	interval time.Duration
	slaac    bool
	paths    []string
	suffix   string
	snapshot atomic.Pointer[leaseSnapshot]
}

type leaseSnapshot struct {
	reverse map[string]lease
	forward map[string][]lease
}

func newLeaseHosts(source string) (*leaseHosts, error) {
	var paths []string
	switch source {
	case "dnsmasq":
		paths = []string{"/tmp/dhcp.leases", "/var/lib/misc/dnsmasq.leases"}
	case "odhcpd":
		paths = []string{"/tmp/odhcpd.leases", "/tmp/hosts/odhcpd"}
	case "isc":
		paths = []string{"/var/lib/dhcp/dhcpd.leases", "/var/lib/dhcpd/dhcpd.leases"}
	default:
		return nil, fmt.Errorf("host must be dnsmasq, odhcpd or isc")
	}
	return &leaseHosts{source: source, paths: paths, suffix: ".lan", interval: 60 * time.Second}, nil
}

func (h *leaseHosts) refresh() { h.refreshWithSLAAC(nil) }

func (h *leaseHosts) refreshWithSLAAC(ctx context.Context) {
	for _, p := range h.paths {
		st, err := os.Stat(p)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !st.Mode().IsRegular() || st.Size() > 16<<20 {
			return
		}
		b, err := os.ReadFile(p)
		if err != nil || len(b) > 16<<20 {
			return
		}
		entries := parseLeases(h.source, string(b))
		if h.slaac && ctx != nil {
			enrichSLAAC(ctx, entries)
		}
		h.publish(entries)
		return
	}
	h.publish(nil)
}

func putLease(m map[string]lease, ip, hostname string, expires time.Time, hardware ...string) {
	key, err := dns.ReverseAddr(ip)
	if err != nil {
		return
	}
	delete(m, key)
	hostname = dns.Fqdn(hostname)
	if hostname == "." || strings.ContainsAny(hostname, "*\\") || strings.HasPrefix(hostname, "-.") {
		return
	}
	if !validLeaseName(hostname) {
		return
	}
	l := lease{ip: net.ParseIP(ip), name: hostname, expires: expires}
	if len(hardware) > 0 {
		l.mac, _ = net.ParseMAC(hardware[0])
	}
	m[key] = l
}

func validLeaseName(name string) bool {
	if _, ok := dns.IsDomainName(name); !ok {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, c := range strings.ToLower(label) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func unixLease(value string) (time.Time, bool) {
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n < -1 {
		return time.Time{}, false
	}
	if n <= 0 {
		return time.Time{}, true
	}
	return time.Unix(n, 0), true
}

var iscTokens = regexp.MustCompile(`#[^\n]*|"(?:[^"\\]|\\.)*"|[^\s{};"#]+|[{};]`)

func parseLeases(source, text string) map[string]lease {
	m := make(map[string]lease)
	if source == "isc" {
		parseISC(m, text)
		return m
	}
	// odhcpd may contain both hosts rows and richer lease metadata. Apply
	// metadata after hosts rows so expiry information takes precedence.
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if source == "dnsmasq" && len(f) >= 5 {
			if expires, ok := unixLease(f[0]); ok {
				putLease(m, f[2], f[3], expires, f[1])
			}
		}
		if source == "odhcpd" && net.ParseIP(f[0]) != nil {
			putLease(m, f[0], f[1], time.Time{})
		}
	}
	if source == "odhcpd" {
		for _, line := range strings.Split(text, "\n") {
			f := strings.Fields(line)
			if len(f) < 9 || f[0] != "#" {
				continue
			}
			expires, ok := unixLease(f[5])
			if !ok {
				continue
			}
			if f[5] == "0" {
				expires = time.Unix(0, 0)
			}
			for _, a := range f[8:] {
				ip, prefix, _ := strings.Cut(a, "/")
				addr := net.ParseIP(ip)
				if addr == nil {
					continue
				}
				if (addr.To4() != nil && prefix == "32") || (addr.To4() == nil && prefix == "128") {
					if f[3] == "ipv4" {
						putLease(m, ip, f[4], expires, f[2])
					} else {
						putLease(m, ip, f[4], expires)
					}
				}
			}
		}
	}
	return m
}

// Only the last declaration of an address in an ISC lease journal is current.
func parseISC(m map[string]lease, text string) {
	tokens := iscTokens.FindAllString(text, -1)
	depth := 0
	for i := 0; i < len(tokens); i++ {
		switch tokens[i] {
		case "{":
			depth++
		case "}":
			depth--
		}
		if depth != 0 || tokens[i] != "lease" || i+2 >= len(tokens) || tokens[i+2] != "{" {
			continue
		}
		ip := tokens[i+1]
		i += 2
		active, valid, closed := false, false, false
		var hostname, hardware string
		var expires time.Time
		start := i + 1
		level := 1
		for i++; i < len(tokens); i++ {
			t := tokens[i]
			if strings.HasPrefix(t, "#") {
				continue
			}
			if t == "{" {
				level++
				continue
			}
			if t == "}" {
				level--
				if level == 0 {
					closed = true
					break
				}
				if level == 1 {
					start = i + 1
				}
				continue
			}
			if t != ";" || level != 1 {
				continue
			}
			var f []string
			for _, v := range tokens[start:i] {
				if !strings.HasPrefix(v, "#") {
					f = append(f, v)
				}
			}
			start = i + 1
			if len(f) == 3 && f[0] == "binding" && f[1] == "state" {
				active = f[2] == "active"
			}
			if len(f) == 3 && f[0] == "hardware" && f[1] == "ethernet" {
				hardware = f[2]
			}
			if len(f) == 2 && f[0] == "client-hostname" {
				hostname, _ = strconv.Unquote(f[1])
			}
			if len(f) == 2 && f[0] == "ends" && f[1] == "never" {
				valid = true
			}
			if len(f) == 4 && f[0] == "ends" {
				var err error
				expires, err = time.Parse("2006/01/02 15:04:05", f[2]+" "+f[3])
				valid = err == nil
			}
			if len(f) == 3 && f[0] == "ends" && f[1] == "epoch" {
				expires, valid = unixLease(f[2])
			}
		}
		if !closed {
			return
		}
		if !active || !valid {
			hostname = ""
		}
		putLease(m, ip, hostname, expires, hardware)
	}
}

func (h *leaseHosts) publish(entries map[string]lease) {
	snapshot := &leaseSnapshot{reverse: entries, forward: make(map[string][]lease)}
	for key, l := range entries {
		name := strings.TrimSuffix(l.name, ".")
		suffix := strings.TrimSuffix(h.suffix, ".")
		if !strings.HasSuffix(strings.ToLower(name), strings.ToLower(suffix)) {
			name += suffix
		}
		l.name = dns.Fqdn(name)
		if _, ok := dns.IsDomainName(l.name); !ok {
			delete(entries, key)
			continue
		}
		entries[key] = l
		name = strings.ToLower(l.name)
		snapshot.forward[name] = append(snapshot.forward[name], l)
	}
	h.snapshot.Store(snapshot)
}

func (h *leaseHosts) answer(r *dns.Msg) *dns.Msg {
	if r.Opcode != dns.OpcodeQuery || len(r.Question) != 1 || r.Question[0].Qclass != dns.ClassINET {
		return nil
	}
	snapshot := h.snapshot.Load()
	if snapshot == nil {
		return nil
	}
	q := r.Question[0]
	key := strings.ToLower(q.Name)
	var leases []lease
	switch q.Qtype {
	case dns.TypePTR:
		if l, ok := snapshot.reverse[key]; ok {
			leases = []lease{l}
		}
	case dns.TypeA, dns.TypeAAAA:
		leases = snapshot.forward[key]
	}
	var answers []dns.RR
	for _, l := range leases {
		ttl := uint32(5)
		if !l.expires.IsZero() {
			left := time.Until(l.expires)
			if left <= 0 {
				continue
			}
			if left < 5*time.Second {
				ttl = uint32(left / time.Second)
			}
		}
		hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: ttl}
		switch q.Qtype {
		case dns.TypePTR:
			answers = append(answers, &dns.PTR{Hdr: hdr, Ptr: l.name})
		case dns.TypeA:
			if ip := l.ip.To4(); ip != nil {
				answers = append(answers, &dns.A{Hdr: hdr, A: ip})
			}
		case dns.TypeAAAA:
			if l.ip.To4() == nil {
				answers = append(answers, &dns.AAAA{Hdr: hdr, AAAA: l.ip})
			}
		}
	}
	if len(answers) == 0 {
		return nil
	}
	m := new(dns.Msg).SetReply(r)
	m.RecursionAvailable = true
	m.Answer = answers
	return m
}

func (h *leaseHosts) watch(ctx context.Context) {
	tick := time.NewTicker(h.interval)
	defer tick.Stop()
	if h.slaac {
		h.refreshWithSLAAC(ctx)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			h.refreshWithSLAAC(ctx)
		}
	}
}
