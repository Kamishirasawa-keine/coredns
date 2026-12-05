package host

import (
	"context"
	"os/exec"
	"strings"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/pkg/log"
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
	interval := 60 * time.Second
	var slaac bool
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
			if seen[name] {
				return nil, c.Errf("duplicate host option %q", name)
			}
			seen[name] = true
			if name == "slaac" {
				if len(args) != 0 {
					return nil, c.ArgErr()
				}
				slaac = true
				continue
			}
			if len(args) != 1 {
				return nil, c.ArgErr()
			}
			switch name {
			case "interval":
				var err error
				interval, err = time.ParseDuration(args[0])
				if err != nil || interval <= 0 {
					return nil, c.Err("interval must be a positive duration")
				}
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
	h.suffix, h.interval, h.slaac = suffix, interval, slaac
	return h, nil
}

func setup(c *caddy.Controller) error {
	h, err := parseConfig(c)
	if err != nil {
		return plugin.Error("host", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.OnStartup(func() error {
		if h.slaac {
			for _, tool := range []string{"ip", "ping"} {
				if _, err := exec.LookPath(tool); err != nil {
					log.NewWithPlugin("host").Warningf("SLAAC discovery disabled: %s not found", tool)
					h.slaac = false
					break
				}
			}
		}
		h.refresh()
		go h.watch(ctx)
		return nil
	})
	c.OnShutdown(func() error { cancel(); return nil })
	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler { return &handler{next, h} })
	return nil
}
