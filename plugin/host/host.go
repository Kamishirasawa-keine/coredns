package host

import (
	"context"
	"strings"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	"github.com/miekg/dns"
)

func init() { plugin.Register("host", setup) }

type handler struct {
	next  plugin.Handler
	hosts *leaseHosts
}

func (h *handler) Name() string { return "host" }
func (h *handler) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	if reply := h.hosts.answer(r); reply != nil {
		return dns.RcodeSuccess, w.WriteMsg(reply)
	}
	return plugin.NextOrFailure(h.Name(), h.next, ctx, w, r)
}

func parseConfig(c *caddy.Controller) (*leaseHosts, error) {
	source, suffix := "dnsmasq", ".lan"
	seen := map[string]bool{}
	for c.Next() {
		if seen["host"] {
			return nil, plugin.ErrOnce
		}
		seen["host"] = true
		if len(c.RemainingArgs()) != 0 {
			return nil, c.ArgErr()
		}
		for c.NextBlock() {
			name := c.Val()
			args := c.RemainingArgs()
			if len(args) != 1 || seen[name] {
				return nil, c.ArgErr()
			}
			seen[name] = true
			switch name {
			case "srv":
				source = args[0]
			case "suffix":
				suffix = strings.TrimSuffix(args[0], ".")
				if !strings.HasPrefix(suffix, ".") || !validLeaseName(suffix[1:]) {
					return nil, c.Err("suffix must be a DNS suffix such as .lan or .home.arpa")
				}
			default:
				return nil, c.Errf("unknown host option %q", name)
			}
		}
	}
	h, err := newLeaseHosts(source)
	if err != nil {
		return nil, err
	}
	h.suffix = suffix
	return h, nil
}

func setup(c *caddy.Controller) error {
	h, err := parseConfig(c)
	if err != nil {
		return plugin.Error("host", err)
	}
	stop := make(chan struct{})
	c.OnStartup(func() error { h.refresh(); go h.watch(stop); return nil })
	c.OnShutdown(func() error { close(stop); return nil })
	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler { return &handler{next, h} })
	return nil
}
