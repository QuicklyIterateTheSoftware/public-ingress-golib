package publicingress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
)

// EnvSessionHost names the ingresses themselves: a name whose IPv4 addresses
// are those of every ingress that serves now. While the public ingress moves
// to another node there are two, and a service has to be registered at both.
// It is optional: without it Serve keeps one session, dialled by the public
// host name.
//
// Only the address comes from it. The certificate is still checked for the
// public host, so whoever answers this lookup cannot take the place of the
// ingress.
const EnvSessionHost = "QITS_PUBLIC_SESSION_HOST"

const (
	// maxAddresses is how many ingresses Serve registers at.
	maxAddresses = 2
	// maxSessionsInAll bounds the sessions over all addresses.
	maxSessionsInAll = maxAddresses * MaxSessions
	lookupInterval   = 30 * time.Second
	lookupTimeout    = 5 * time.Second
)

// Resolver looks up the IPv4 addresses of QITS_PUBLIC_SESSION_HOST; a
// *net.Resolver is one. It is asked with the network "ip4" and must return
// when ctx ends.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// sessionHostFromEnv is the name to look up, or "" without one. ok is false
// when the value is not a host name.
func sessionHostFromEnv() (name string, ok bool) {
	name = strings.TrimSpace(os.Getenv(EnvSessionHost))
	if name == "" {
		return "", true
	}
	if _, err := netip.ParseAddr(name); err == nil || !endpointHost.MatchString(name) {
		return name, false
	}
	return name, true
}

// lookup is one lookup of the session host: its IPv4 addresses, sorted,
// without duplicates, at least one.
func (c *claimer) lookup(ctx context.Context) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	found, err := c.resolver.LookupNetIP(ctx, "ip4", c.sessionHost)
	if err != nil {
		return nil, err
	}
	var addrs []netip.Addr
	for _, a := range found {
		if a = a.Unmap(); a.Is4() {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		return nil, errors.New("the name has no IPv4 address")
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	return slices.Compact(addrs), nil
}

// supervisor decides where the claimer registers: one loop at each address
// of the session host, or one loop by the public host name while there is no
// address to use. Only its own goroutine touches it.
//
// A loop owns dialling, not sessions. A stopped loop leaves its session
// serving, and a loop that starts takes over a session that is there already
// (claimer.takeOver). That is how a session made by name becomes that of its
// address, and how an address that comes back finds its session again.
type supervisor struct {
	c *claimer
	// loops are the running ones; the zero Addr is the one by name.
	loops map[netip.Addr]*runningLoop
	// failing: the last lookup failed, and that was said.
	failing bool
	// tooMany is the last set of addresses that was more than maxAddresses.
	tooMany []netip.Addr
}

type runningLoop struct {
	stop   context.CancelFunc
	done   chan struct{}
	outage outage // to be read after done
}

// supervise looks the session host up, now and every lookupInterval, until
// ctx ends.
func (c *claimer) supervise(ctx context.Context) {
	s := &supervisor{c: c, loops: map[netip.Addr]*runningLoop{}}
	tick := time.NewTicker(c.lookupEvery)
	defer tick.Stop()
	for {
		addrs, err := c.lookup(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			s.lookupFailed(ctx, err)
		} else {
			s.lookupFound(ctx, addrs)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// lookupFailed keeps the addresses of the last lookup. Only when no session
// holds a claim, so that nothing can be lost, it registers by name again.
func (s *supervisor) lookupFailed(ctx context.Context, err error) {
	if !s.failing {
		s.failing = true
		s.c.log.Info("the addresses of the public ingress could not be looked up; the sessions stay as they are, and without any the public host name is dialled. Said once until a lookup succeeds.",
			"sessionHost", s.c.sessionHost, "error", err)
	}
	if _, byName := s.loops[netip.Addr{}]; byName || s.c.holdsClaim() {
		return
	}
	s.register(ctx, []netip.Addr{{}})
}

func (s *supervisor) lookupFound(ctx context.Context, addrs []netip.Addr) {
	s.failing = false
	if len(addrs) > maxAddresses {
		all := addrs
		addrs = s.choose(addrs)
		if !slices.Equal(all, s.tooMany) {
			s.tooMany = all
			s.c.log.Warn("the public ingress has more addresses than this service registers at; the others are not dialled",
				"sessionHost", s.c.sessionHost, "addresses", fmt.Sprint(all), "dialled", fmt.Sprint(addrs))
		}
	}
	s.register(ctx, addrs)
}

// choose takes maxAddresses of the sorted addrs: first those with a loop, then
// those where a session serves, then the lowest.
func (s *supervisor) choose(addrs []netip.Addr) []netip.Addr {
	rank := func(a netip.Addr) int {
		if _, ok := s.loops[a]; ok {
			return 0
		}
		if s.c.servingAt(a) {
			return 1
		}
		return 2
	}
	chosen := slices.Clone(addrs)
	slices.SortStableFunc(chosen, func(a, b netip.Addr) int { return rank(a) - rank(b) })
	return chosen[:maxAddresses]
}

// register makes the loops those of addrs. A loop that is there already is
// not touched.
func (s *supervisor) register(ctx context.Context, addrs []netip.Addr) {
	var last outage
	for a, l := range s.loops {
		if slices.Contains(addrs, a) {
			continue
		}
		// Waited for: only one loop at a time reads the events of a session.
		l.stop()
		<-l.done
		delete(s.loops, a)
		last = l.outage
		if a.IsValid() {
			s.c.log.Info("the public ingress has left an address; it is not dialled again, and a session there serves until that ingress ends it", "address", a.String())
		}
	}
	if s.c.holdsClaim() || len(s.loops) > 0 {
		last = outage{}
	}
	s.c.setAddresses(addrs)
	for _, a := range addrs {
		if _, ok := s.loops[a]; ok {
			continue
		}
		to := target{dial: s.c.addr, log: s.c.log}
		if a.IsValid() {
			to = target{addr: a, dial: net.JoinHostPort(a.String(), s.c.port), log: s.c.log.With("address", a.String())}
			to.log.Info("registering at an address of the public ingress", "sessionHost", s.c.sessionHost)
		}
		dialling, stop := context.WithCancel(ctx)
		// An outage goes on when all that changed is how the ingress is
		// dialled; else its WARN would never come while the lookups flap.
		l := &runningLoop{stop: stop, done: make(chan struct{}), outage: last}
		s.loops[a] = l
		s.c.wg.Add(1)
		go func() {
			defer s.c.wg.Done()
			defer close(l.done)
			s.c.loop(ctx, dialling, to, &l.outage)
		}()
	}
}

// remoteAddr is the IP address at the other end of conn, or the zero Addr.
func remoteAddr(conn net.Conn) netip.Addr {
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return a.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}
