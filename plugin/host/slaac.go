package host

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

func eui64(prefix netip.Prefix, mac net.HardwareAddr) (netip.Addr, bool) {
	if prefix.Bits() != 64 || !prefix.Addr().Is6() || !prefix.Addr().IsGlobalUnicast() || len(mac) != 6 || mac[0]&1 != 0 || bytes.Equal(mac, make([]byte, 6)) {
		return netip.Addr{}, false
	}
	a := prefix.Masked().Addr().As16()
	copy(a[8:11], mac[:3])
	a[8] ^= 2
	a[11], a[12] = 0xff, 0xfe
	copy(a[13:], mac[3:])
	return netip.AddrFrom16(a), true
}

type slaacDevice struct {
	name   string
	v4, v6 []netip.Prefix
}
type slaacCandidate struct {
	addr   netip.Addr
	device string
	lease  lease
}

func candidates(entries map[string]lease, devices []slaacDevice, now time.Time) []slaacCandidate {
	var out []slaacCandidate
	seen := map[struct {
		addr   netip.Addr
		device string
	}]bool{}
	for _, l := range entries {
		if len(l.mac) != 6 || !l.expires.IsZero() && !l.expires.After(now) {
			continue
		}
		ip, ok := netip.AddrFromSlice(l.ip)
		if !ok || !ip.Unmap().Is4() {
			continue
		}
		for _, dev := range devices {
			onlink := false
			for _, prefix := range dev.v4 {
				if prefix.Contains(ip.Unmap()) {
					onlink = true
					break
				}
			}
			if !onlink {
				continue
			}
			for _, prefix := range dev.v6 {
				addr, ok := eui64(prefix, l.mac)
				if !ok {
					continue
				}
				k := struct {
					addr   netip.Addr
					device string
				}{addr, dev.name}
				if seen[k] {
					continue
				}
				seen[k] = true
				out = append(out, slaacCandidate{addr, dev.name, l})
			}
		}
	}
	return out
}

func slaacDevices() []slaacDevice {
	interfaces, _ := net.Interfaces()
	var devices []slaacDevice
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		d := slaacDevice{name: iface.Name}
		for _, a := range addrs {
			prefix, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			if prefix.Addr().Is4() {
				d.v4 = append(d.v4, prefix)
			} else if prefix.Bits() == 64 && prefix.Addr().IsGlobalUnicast() {
				d.v6 = append(d.v6, prefix)
			}
		}
		if len(d.v4) > 0 && len(d.v6) > 0 {
			devices = append(devices, d)
		}
	}
	return devices
}

func reachableNeighbor(raw string, c slaacCandidate) bool {
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[len(f)-1] != "REACHABLE" {
			continue
		}
		addr, err := netip.ParseAddr(f[0])
		if err != nil || addr != c.addr {
			continue
		}
		for i := 1; i+1 < len(f); i++ {
			if f[i] == "lladdr" {
				mac, err := net.ParseMAC(f[i+1])
				if err == nil && bytes.Equal(mac, c.lease.mac) {
					return true
				}
			}
		}
	}
	return false
}

func enrichSLAAC(ctx context.Context, entries map[string]lease) {
	ipTool, err := exec.LookPath("ip")
	if err != nil {
		return
	}
	pingTool, err := exec.LookPath("ping")
	if err != nil {
		return
	}
	cs := candidates(entries, slaacDevices(), time.Now())
	if len(cs) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var mu sync.Mutex
	for worker := 0; worker < min(8, len(cs)); worker++ {
		wg.Go(func() {
			for i := worker; i < len(cs) && ctx.Err() == nil; i += min(8, len(cs)) {
				c := cs[i]
				// Even without an echo reply, an answered Neighbor Solicitation can
				// establish reachability. Require a matching MAC in the kernel table.
				probe, end := context.WithTimeout(ctx, time.Second)
				_ = exec.CommandContext(probe, pingTool, "-6", "-I", c.device, "-c", "1", "-W", "1", c.addr.String()).Run()
				end()
				raw, err := exec.CommandContext(ctx, ipTool, "-6", "neigh", "show", "to", c.addr.String(), "dev", c.device).Output()
				if err != nil || !reachableNeighbor(string(raw), c) {
					continue
				}
				key, _ := dns.ReverseAddr(c.addr.String())
				mu.Lock()
				if _, ok := entries[key]; !ok {
					l := c.lease
					l.ip = net.IP(c.addr.AsSlice())
					entries[key] = l
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
}
