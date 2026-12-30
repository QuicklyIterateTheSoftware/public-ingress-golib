package publicingress

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// sessionName is the session host of these tests; only fakeResolver knows it.
const sessionName = "sessions.ingress.public.example.test"

const (
	ipA = "127.0.0.1"
	ipB = "127.0.0.2"
	ipC = "127.0.0.3"
)

// session runs one session at the address of the claimer, as the tests of one
// session call it.
func (c *claimer) session(ctx context.Context, log *slog.Logger, goaway func()) (bool, error) {
	return c.hold(ctx, ctx, target{dial: c.addr, log: log}, &held{}, goaway)
}

// fakeResolver answers what the test sets.
type fakeResolver struct {
	mu      sync.Mutex
	addrs   []netip.Addr
	err     error
	lookups int
	bad     string // what was wrong with a lookup
}

var errLookup = errors.New("the test's resolver has no answer")

func ips(texts ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range texts {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func (r *fakeResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lookups++
	if end, ok := ctx.Deadline(); !ok || time.Until(end) > lookupTimeout || network != "ip4" || host != sessionName {
		r.bad = fmt.Sprintf("network %q host %q deadline %v", network, host, ok)
	}
	return slices.Clone(r.addrs), r.err
}

func (r *fakeResolver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lookups
}

// rig is a service and the ingresses it may find: one port, an address each.
type rig struct {
	t        *testing.T
	p        *pki
	port     string
	lns      map[string]net.Listener
	resolver *fakeResolver
	logs     *lockedBuffer
	opts     Options
	c        *claimer
	cancel   context.CancelFunc
	done     chan struct{}
	entered  chan string
	finish   chan struct{}
	finished sync.Once
}

// newRig holds one port at each of the addresses.
func newRig(t *testing.T, addrs ...string) *rig {
	t.Helper()
	r := &rig{t: t, p: newPKI(t), resolver: &fakeResolver{}, logs: &lockedBuffer{},
		entered: make(chan string, 16), finish: make(chan struct{})}
	for try := 0; r.lns == nil; try++ {
		port := "0"
		lns := map[string]net.Listener{}
		for _, a := range addrs {
			ln, err := net.Listen("tcp", net.JoinHostPort(a, port))
			if err != nil {
				if try == 20 {
					t.Fatal(err)
				}
				break
			}
			lns[a] = ln
			_, port, _ = net.SplitHostPort(ln.Addr().String())
		}
		if len(lns) == len(addrs) {
			r.lns, r.port = lns, port
			break
		}
		for _, ln := range lns {
			_ = ln.Close()
		}
	}
	for _, ln := range r.lns {
		t.Cleanup(func() { _ = ln.Close() })
	}
	endpointEnv(t, ingressName, r.port)
	t.Setenv(EnvSessionHost, sessionName)
	r.opts = Options{Prefixes: []string{"/svc/api/public"}, Handler: http.HandlerFunc(r.handle),
		Workload: workload{r.p.leaf(t, nil, "application:svc")}, Roots: r.p.pool, Resolver: r.resolver,
		ReleaseGrace: 10 * time.Millisecond, DrainTimeout: 5 * time.Second,
		Log: slog.New(slog.NewTextHandler(r.logs, nil))}
	return r
}

// handle answers at once, but holds /slow until letGo.
func (r *rig) handle(w http.ResponseWriter, req *http.Request) {
	if strings.HasSuffix(req.URL.Path, "/slow") {
		r.entered <- req.URL.Path
		<-r.finish
	}
	_, _ = io.WriteString(w, "svc")
}

func (r *rig) letGo() { r.finished.Do(func() { close(r.finish) }) }

func (r *rig) ingress(addr string) *fakeIngress { return r.ingressNamed(addr, ingressName) }

func (r *rig) ingressNamed(addr, certificate string) *fakeIngress {
	r.t.Helper()
	return newFakeOn(r.t, r.p, r.lns[addr], ALPN, certificate)
}

// answer is what the session host has from now on; none means it fails.
func (r *rig) answer(addrs ...string) {
	r.resolver.mu.Lock()
	defer r.resolver.mu.Unlock()
	r.resolver.addrs, r.resolver.err = ips(addrs...), nil
	if len(addrs) == 0 {
		r.resolver.err = errLookup
	}
}

// change is answer, and waits until the service has acted on it.
func (r *rig) change(addrs ...string) {
	r.t.Helper()
	r.answer(addrs...)
	r.lookups(2)
}

// lookups waits for n more lookups: all but the last were acted on.
func (r *rig) lookups(n int) {
	r.t.Helper()
	from := r.resolver.count()
	eventually(r.t, "more lookups", func() bool { return r.resolver.count() >= from+n })
}

// quiet gives anything that would still dial the time to: many first backoffs.
func (r *rig) quiet() {
	r.t.Helper()
	r.lookups(15)
}

// start runs the service as Serve does, in the tempo of a test. byName is
// where the public host name leads.
func (r *rig) start(byName string) {
	r.t.Helper()
	c, err := claimerFromEnv(r.opts)
	if err != nil {
		r.t.Fatal(err)
	}
	c.addr, c.lookupEvery = byName, 10*time.Millisecond
	c.firstBackoff = 5 * time.Millisecond
	r.run(c)
}

func (r *rig) run(c *claimer) {
	r.c = c
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel, r.done = cancel, make(chan struct{})
	go func() {
		defer close(r.done)
		c.run(ctx)
	}()
	r.t.Cleanup(r.stop)
}

// stop ends the service and looks for goroutines it left behind.
func (r *rig) stop() {
	r.letGo()
	r.cancel()
	select {
	case <-r.done:
	case <-time.After(10 * time.Second):
		r.t.Error("the service did not end")
		return
	}
	var left string
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if left = clientGoroutines(); left == "" {
			break
		}
	}
	if left != "" {
		r.t.Errorf("goroutines left after the end:\n%s", left)
	}
	r.resolver.mu.Lock()
	defer r.resolver.mu.Unlock()
	if r.resolver.bad != "" {
		r.t.Errorf("a lookup with %s", r.resolver.bad)
	}
}

func clientGoroutines() string {
	buf := make([]byte, 1<<20)
	var left []string
	for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		for _, of := range []string{"publicingress.(*claimer)", "publicingress.(*supervisor)", "publicingress.newListener"} {
			if strings.Contains(g, of) {
				left = append(left, g)
				break
			}
		}
	}
	return strings.Join(left, "\n\n")
}

// one waits for one live session at f and gives it.
func (r *rig) one(f *fakeIngress) *fakeSession {
	r.t.Helper()
	eventually(r.t, "one session at "+f.addr, func() bool { return f.live() == 1 })
	return f.granted()[0]
}

// untouched checks that f has only the session s, claimed once.
func (r *rig) untouched(f *fakeIngress, s *fakeSession) {
	r.t.Helper()
	if g := f.granted(); len(g) != 1 || g[0] != s || s.ys.IsClosed() || f.claims.Load() != 1 {
		r.t.Fatalf("%s: %d sessions, %d claims; its session was touched", f.addr, len(g), f.claims.Load())
	}
}

func (r *rig) serves(f *fakeIngress) {
	r.t.Helper()
	if code, body, err := get(f.front.URL + "/svc/api/public/x"); err != nil || code != 200 || body != "svc" {
		r.t.Fatalf("%s: %d %q %v", f.addr, code, body, err)
	}
}

// slow starts a request at f that runs until letGo; the func checks its end.
func (r *rig) slow(f *fakeIngress) (finishes func()) {
	r.t.Helper()
	got := make(chan string, 1)
	go func() {
		code, body, err := get(f.front.URL + "/svc/api/public/slow")
		got <- fmt.Sprintf("%d %s %v", code, body, err)
	}()
	select {
	case <-r.entered:
	case <-time.After(5 * time.Second):
		r.t.Fatal("the slow request did not reach the handler")
	}
	return func() {
		r.t.Helper()
		r.letGo()
		if s := <-got; s != "200 svc <nil>" {
			r.t.Fatalf("the request running at %s: %s", f.addr, s)
		}
	}
}

func (r *rig) said(text string) int { return strings.Count(r.logs.String(), text) }

func closeSession(s *fakeSession) { _ = s.ys.Close() }

func TestWithoutASessionHostThereIsOneSessionByNameAndNoLookup(t *testing.T) {
	for name, set := range map[string]func(t *testing.T, o *Options, f *fakeIngress){
		"no variable":          func(t *testing.T, _ *Options, _ *fakeIngress) { t.Setenv(EnvSessionHost, " ") },
		"the caller's address": func(_ *testing.T, o *Options, f *fakeIngress) { o.Address = f.addr },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, ipA, ipB)
			a, b := r.ingress(ipA), r.ingress(ipB)
			r.answer(ipB)
			set(t, &r.opts, a)
			r.start(a.addr)
			s := r.one(a)
			r.serves(a)
			a.goawayKeepGranting()
			eventually(t, "a new session after the goaway", func() bool { return a.live() == 2 })
			closeSession(s)
			time.Sleep(50 * time.Millisecond)
			if r.resolver.count() != 0 || b.claims.Load() != 0 || strings.Contains(r.logs.String(), "WARN") {
				t.Fatalf("%d lookups, %d claims elsewhere, log %s", r.resolver.count(), b.claims.Load(), r.logs)
			}
		})
	}
}

func TestASessionHostThatIsNoHostNameIsIgnoredWithOneWarn(t *testing.T) {
	for _, bad := range []string{"localhost", "192.0.2.7", "https://" + sessionName, sessionName + ":443", "a b.example"} {
		t.Run(bad, func(t *testing.T) {
			r := newRig(t, ipA)
			a := r.ingress(ipA)
			t.Setenv(EnvSessionHost, bad)
			r.start(a.addr)
			r.one(a)
			r.serves(a)
			if r.said("level=WARN") != 1 || r.said(EnvSessionHost) != 1 || r.resolver.count() != 0 {
				t.Fatalf("%d lookups, log %s", r.resolver.count(), r.logs)
			}
		})
	}
}

func TestANameThatDoesNotResolveLeavesOneSessionByName(t *testing.T) {
	r := newRig(t, ipA)
	a := r.ingress(ipA)
	r.answer()
	r.start(a.addr)
	s := r.one(a)
	r.serves(a)
	r.quiet() // it goes on looking
	r.untouched(a, s)
	if n := r.said("could not be looked up"); n != 1 {
		t.Fatalf("said %d times: %s", n, r.logs)
	}
}

func TestTheSessionByNameBecomesThatOfItsAddress(t *testing.T) {
	r := newRig(t, ipA, ipB)
	a, b := r.ingress(ipA), r.ingress(ipB)
	name := newMesh(t, a.addr) // at the IP address of a, on a port of its own
	r.answer()
	r.start(name.addr)
	s := r.one(a)
	finishes := r.slow(a)
	r.change(ipA, ipB)
	r.one(b)
	r.serves(b)
	r.quiet()
	r.untouched(a, s)
	finishes()
	// From now on it is dialled at the address, not by name.
	name.point("127.0.0.1:1")
	closeSession(s)
	eventually(t, "a new session at the address", func() bool { return a.claims.Load() == 2 && a.live() == 1 })
}

func TestTheSessionByNameElsewhereServesOnAndIsNotDialledAgain(t *testing.T) {
	r := newRig(t, ipA, ipB, ipC)
	a, b, elsewhere := r.ingress(ipA), r.ingress(ipB), r.ingress(ipC)
	r.answer()
	r.start(elsewhere.addr)
	s := r.one(elsewhere)
	finishes := r.slow(elsewhere)
	r.change(ipA, ipB)
	r.one(a)
	r.one(b)
	r.untouched(elsewhere, s)
	elsewhere.goawayKeepGranting()
	r.quiet()
	r.untouched(elsewhere, s)
	finishes()
}

func TestAFailedLookupChangesNoSessionThatHoldsAClaim(t *testing.T) {
	r := newRig(t, ipA, ipB, ipC)
	a, b, byName := r.ingress(ipA), r.ingress(ipB), r.ingress(ipC)
	r.answer(ipA, ipB)
	r.start(byName.addr)
	sa, sb := r.one(a), r.one(b)
	finishes := r.slow(a)
	r.change() // an error
	r.quiet()
	r.resolver.mu.Lock()
	r.resolver.err = nil // and no address
	r.resolver.mu.Unlock()
	r.quiet()
	r.untouched(a, sa)
	r.untouched(b, sb)
	finishes()

	// The last addresses are still dialled.
	closeSession(sb)
	eventually(t, "a new session at the second address", func() bool { return b.claims.Load() == 2 && b.live() == 1 })
	r.untouched(a, sa)
	if byName.claims.Load() != 0 {
		t.Fatal("dialled by name while a session holds a claim")
	}
}

func TestAFailedLookupWithoutAClaimDialsByNameUntilOneWorks(t *testing.T) {
	r := newRig(t, ipA, ipC)
	a, byName := r.ingress(ipA), r.ingress(ipC)
	r.answer(ipA)
	r.start(byName.addr)
	s := r.one(a)
	r.change()
	a.refuse.Store(true)
	closeSession(s)
	named := r.one(byName)
	r.quiet()
	r.untouched(byName, named)

	a.refuse.Store(false)
	r.change(ipA)
	r.one(a)
	byName.goawayKeepGranting()
	r.quiet()
	r.untouched(byName, named)
}

func TestOneAddressHasOneSession(t *testing.T) {
	r := newRig(t, ipA, ipC)
	a, byName := r.ingress(ipA), r.ingress(ipC)
	r.answer(ipA, "::ffff:"+ipA, ipA)
	r.start(byName.addr)
	s := r.one(a)
	r.serves(a)
	r.quiet()
	r.untouched(a, s)
	if byName.claims.Load() != 0 {
		t.Fatal("dialled by name as well")
	}
	if r.said("address="+ipA) == 0 {
		t.Fatalf("the log does not name the address: %s", r.logs)
	}
}

func TestTwoAddressesHaveOneSessionEach(t *testing.T) {
	r := newRig(t, ipA, ipB)
	a, b := r.ingress(ipA), r.ingress(ipB)
	r.answer(ipA, ipB)
	r.start("127.0.0.1:1")
	sa, sb := r.one(a), r.one(b)
	r.serves(a)
	r.serves(b)
	r.quiet()
	r.untouched(a, sa)
	r.untouched(b, sb)
}

func TestOfThreeAddressesTwoAreDialledAndThoseInUseStay(t *testing.T) {
	r := newRig(t, ipA, ipB, ipC)
	a, b, c := r.ingress(ipA), r.ingress(ipB), r.ingress(ipC)
	r.answer(ipB, ipC)
	r.start("127.0.0.1:1")
	sb, sc := r.one(b), r.one(c)
	r.change(ipA, ipB, ipC)
	r.change(ipC, ipA, ipB) // the same set
	r.quiet()
	r.untouched(b, sb)
	r.untouched(c, sc)
	if a.claims.Load() != 0 {
		t.Fatal("a third address was dialled")
	}
	const warning = "more addresses than this service registers at"
	if n := r.said(warning); n != 1 {
		t.Fatalf("%d WARNs for one set", n)
	}
	r.change(ipA, ipB, ipC, "127.0.0.4")
	if n := r.said(warning); n != 2 {
		t.Fatalf("%d WARNs for two sets", n)
	}
	r.untouched(b, sb)
	r.untouched(c, sc)
}

func TestOfThreeNewAddressesTheLowestAreDialled(t *testing.T) {
	r := newRig(t, ipA, ipB, ipC)
	a, b, c := r.ingress(ipA), r.ingress(ipB), r.ingress(ipC)
	r.answer(ipC, ipB, ipA)
	r.start("127.0.0.1:1")
	r.one(a)
	r.one(b)
	r.quiet()
	if c.claims.Load() != 0 {
		t.Fatal("the highest of three was dialled")
	}
}

func TestOfThreeAddressesThatOfTheSessionByNameIsInUse(t *testing.T) {
	r := newRig(t, ipA, ipB, ipC)
	a, b, c := r.ingress(ipA), r.ingress(ipB), r.ingress(ipC)
	r.answer()
	r.start(c.addr)
	s := r.one(c)
	r.change(ipA, ipB, ipC)
	r.one(a)
	r.quiet()
	r.untouched(c, s)
	if b.claims.Load() != 0 {
		t.Fatal("a third address was dialled")
	}
}

func TestAnAddressThatGoesIsNotDialledAgain(t *testing.T) {
	r := newRig(t, ipA, ipB)
	a, b := r.ingress(ipA), r.ingress(ipB)
	r.answer(ipA, ipB)
	r.start("127.0.0.1:1")
	sa, sb := r.one(a), r.one(b)
	atA, atB := r.slow(a), r.slow(b)
	r.change(ipB)
	r.quiet()
	r.untouched(a, sa) // it serves on
	a.goawayKeepGranting()
	r.quiet()
	r.untouched(a, sa)
	atA()
	r.serves(a)
	closeSession(sa)
	r.quiet()
	if n := a.claims.Load(); n != 1 {
		t.Fatalf("%d claims at an address that is gone", n)
	}
	r.untouched(b, sb)
	atB()
}

func TestABackoffStopsWhenItsAddressGoes(t *testing.T) {
	r := newRig(t, ipA, ipB)
	a, b := r.ingress(ipA), r.ingress(ipB)
	a.refuse.Store(true)
	r.answer(ipA, ipB)
	r.start("127.0.0.1:1")
	sb := r.one(b)
	eventually(t, "a second try", func() bool { return a.claims.Load() >= 2 })
	r.change(ipB)
	// Whatever was dialled before the change has claimed by now.
	time.Sleep(100 * time.Millisecond)
	before := a.claims.Load()
	time.Sleep(500 * time.Millisecond)
	if n := a.claims.Load(); n != before {
		t.Fatalf("%d claims more after the address was gone", n-before)
	}
	r.untouched(b, sb)
}

func TestADialStopsWhenItsAddressGoes(t *testing.T) {
	r := newRig(t, ipA, ipB)
	b := r.ingress(ipB)
	r.answer(ipA, ipB)
	r.start("127.0.0.1:1")
	// It accepts, and never answers the TLS handshake.
	conn, err := r.lns[ipA].Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r.one(b)
	r.change(ipB)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second)) // the dial itself has 15 s
	if _, err := io.Copy(io.Discard, conn); isTimeout(err) {
		t.Fatal("the dial went on after its address was gone")
	}
}

func TestAnAddressThatComesBackKeepsTheSessionThatServes(t *testing.T) {
	r := newRig(t, ipA, ipB)
	a, b := r.ingress(ipA), r.ingress(ipB)
	r.answer(ipA, ipB)
	r.start("127.0.0.1:1")
	sa, sb := r.one(a), r.one(b)
	finishes := r.slow(a)
	r.change(ipB)
	r.change(ipA, ipB)
	r.quiet()
	r.untouched(a, sa)
	finishes()
	// It is watched again.
	closeSession(sa)
	eventually(t, "a new session", func() bool { return a.claims.Load() == 2 && a.live() == 1 })
	r.untouched(b, sb)
}

func TestAnAddressThatComesBackIsDialledWithoutASessionToKeep(t *testing.T) {
	for name, end := range map[string]func(*fakeIngress){
		"it ended":      func(f *fakeIngress) { closeSession(f.granted()[0]) },
		"it had goaway": func(f *fakeIngress) { f.goawayKeepGranting() },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, ipA, ipB)
			a, b := r.ingress(ipA), r.ingress(ipB)
			r.answer(ipA, ipB)
			r.start("127.0.0.1:1")
			r.one(a)
			sb := r.one(b)
			r.change(ipB)
			end(a)
			r.quiet()
			if n := a.claims.Load(); n != 1 {
				t.Fatalf("%d claims while the address was gone", n)
			}
			r.change(ipA, ipB)
			eventually(t, "a new session", func() bool { return a.claims.Load() == 2 })
			r.serves(a)
			r.quiet()
			if n := a.claims.Load(); n != 2 {
				t.Fatalf("%d claims", n)
			}
			r.untouched(b, sb)
		})
	}
}

// The loop heard the goaway and was in its backoff when the address went.
func TestASessionWithAGoawayIsNotUsedAgain(t *testing.T) {
	r := newRig(t, ipA, ipB)
	a, b := r.ingress(ipA), r.ingress(ipB)
	r.answer(ipA, ipB)
	r.start("127.0.0.1:1")
	r.one(a)
	r.one(b)
	a.refuse.Store(true)
	a.goawayKeepGranting()
	eventually(t, "a refused try after the goaway", func() bool { return a.claims.Load() >= 2 })
	r.change(ipB)
	a.refuse.Store(false)
	r.change(ipA, ipB)
	eventually(t, "a new session beside the old one", func() bool { return a.live() == 2 })
}

// A dial that succeeds just as its loop is stopped must not become a second
// session beside that of the loop that follows.
func TestADialThatEndsAfterItsLoopIsNotKept(t *testing.T) {
	r := newRig(t, ipA)
	c, err := claimerFromEnv(r.opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dialling, stop := context.WithCancel(ctx)
	if !c.track(ctx, dialling, &held{}) {
		t.Fatal("refused while it is dialled")
	}
	stop()
	if c.track(ctx, dialling, &held{}) || len(c.live) != 1 {
		t.Fatal("kept after its loop had stopped")
	}
}

func TestASessionThatBreaksIsDialledAgainAtItsAddress(t *testing.T) {
	r := newRig(t, ipA, ipB)
	a, b := r.ingress(ipA), r.ingress(ipB)
	r.answer(ipA, ipB)
	r.start("127.0.0.1:1")
	sa, sb := r.one(a), r.one(b)
	finishes := r.slow(b)
	for n := int32(2); n <= 4; n++ {
		closeSession(sa)
		eventually(t, "a new session", func() bool { return a.claims.Load() == n && a.live() == 1 })
		sa = a.granted()[0]
	}
	r.untouched(b, sb)
	finishes()
}

func TestAfterAGoawayTheNewSessionGoesToTheSameAddress(t *testing.T) {
	r := newRig(t, ipA, ipB)
	a, b := r.ingress(ipA), r.ingress(ipB)
	r.answer(ipA, ipB)
	r.start("127.0.0.1:1")
	r.one(a)
	sb := r.one(b)
	atA, atB := r.slow(a), r.slow(b)
	a.goawayKeepGranting()
	eventually(t, "a second session", func() bool { return a.live() == 2 })
	r.quiet()
	if a.live() != 2 || a.claims.Load() != 2 {
		t.Fatalf("live %d claims %d", a.live(), a.claims.Load())
	}
	r.untouched(b, sb)
	atA()
	atB()
}

func TestTheEndReleasesAndDrainsEverySessionAtTheSameTime(t *testing.T) {
	r := newRig(t, ipA, ipB)
	a, b := r.ingress(ipA), r.ingress(ipB)
	r.answer(ipA, ipB)
	r.opts.DrainTimeout = 2 * time.Second
	r.start("127.0.0.1:1")
	r.one(a)
	r.one(b)
	r.slow(a)
	r.slow(b)
	began := time.Now()
	r.cancel()
	eventually(t, "a release at both", func() bool { return a.releases.Load() == 1 && b.releases.Load() == 1 })
	select {
	case <-r.done:
		t.Fatal("it did not wait for the running requests")
	default:
	}
	<-r.done // neither request ends: both drains run into their limit
	if d := time.Since(began); d < 2*time.Second || d > 3800*time.Millisecond {
		t.Fatalf("the end took %v with a DrainTimeout of 2 s", d)
	}
}

func TestAnIngressWithoutTheCertificateOfThePublicHostGetsNoClaim(t *testing.T) {
	r := newRig(t, ipA, ipB)
	a := r.ingressNamed(ipA, "nodes.public.example.test")
	b := r.ingressNamed(ipB, sessionName)
	r.answer(ipA, ipB)
	r.start("127.0.0.1:1")
	for _, ip := range []string{ipA, ipB} {
		eventually(t, "a refused certificate at "+ip, func() bool {
			for line := range strings.Lines(r.logs.String()) {
				if strings.Contains(line, "address="+ip) && strings.Contains(line, "not "+ingressName) {
					return true
				}
			}
			return false
		})
	}
	if a.claims.Load() != 0 || b.claims.Load() != 0 {
		t.Fatalf("claims %d and %d", a.claims.Load(), b.claims.Load())
	}
}

func TestMaxStreamsHoldsOverTwoIngresses(t *testing.T) {
	r := newRig(t, ipA, ipB)
	a, b := r.ingress(ipA), r.ingress(ipB)
	r.opts.MaxStreams = 2
	r.answer(ipA, ipB)
	r.start("127.0.0.1:1")
	r.one(a)
	r.one(b)
	r.slow(a)
	r.slow(b)
	for _, f := range []*fakeIngress{a, b} {
		if code, _, _ := get(f.front.URL + "/svc/api/public/x"); code != http.StatusBadGateway {
			t.Fatalf("%s: %d over the cap", f.addr, code)
		}
	}
}

func TestAGoawayAtBothIngressesClosesNoSession(t *testing.T) {
	r := newRig(t, ipA, ipB)
	a, b := r.ingress(ipA), r.ingress(ipB)
	r.answer(ipA, ipB)
	r.start("127.0.0.1:1")
	r.one(a)
	r.one(b)
	atA, atB := r.slow(a), r.slow(b)
	a.goawayKeepGranting()
	b.goawayKeepGranting()
	eventually(t, "four sessions", func() bool { return a.live() == 2 && b.live() == 2 })
	r.quiet()
	if a.live() != 2 || b.live() != 2 || r.said("is closed") != 0 {
		t.Fatalf("live %d and %d, log %s", a.live(), b.live(), r.logs)
	}
	atA()
	atB()
}

func TestPastFourSessionsTheOldestAtAnAddressThatIsGoneIsClosed(t *testing.T) {
	r := newRig(t, ipA, ipB, ipC)
	a, b, c := r.ingress(ipA), r.ingress(ipB), r.ingress(ipC)
	r.answer(ipB)
	r.start("127.0.0.1:1")
	r.one(b) // the oldest of all, but its address stays
	r.change(ipA, ipB)
	oldest := r.one(a)
	a.goawayKeepGranting()
	b.goawayKeepGranting()
	eventually(t, "four sessions", func() bool { return a.live() == 2 && b.live() == 2 })
	r.change(ipB, ipC)
	r.one(c)
	eventually(t, "the oldest at the address that is gone closed", func() bool { return a.live() == 1 && oldest.ys.IsClosed() })
	r.quiet()
	if a.live() != 1 || b.live() != 2 || c.live() != 1 {
		t.Fatalf("live %d, %d and %d", a.live(), b.live(), c.live())
	}
}

// issuerSession is what the session numbered n of f sent as an issuer.
func issuerSession(f *fakeIngress, n int) []string {
	var out []string
	for _, l := range issuerLines(f) {
		if rest, ok := strings.CutPrefix(l, fmt.Sprintf("%d ", n)); ok {
			out = append(out, rest)
		}
	}
	return out
}

// names is where in lines the first is that holds text, or -1.
func names(lines []string, text string) int {
	return slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, text) })
}

func TestAUsedKeyReachesBothIngresses(t *testing.T) {
	r := newRig(t, ipA, ipB)
	a, b := r.ingress(ipA), r.ingress(ipB)
	until := time.Unix(4102444800, 0)
	var mu sync.Mutex
	backlog := []Ended{{ID: keyID(1), Until: until}}
	var calls atomic.Int32
	reading, read := make(chan struct{}), make(chan struct{})
	iss := &Issuer{PublicKeys: testKeys(), Ended: func(context.Context) ([]Ended, error) {
		mu.Lock()
		list := slices.Clone(backlog)
		mu.Unlock()
		if calls.Add(1) == 2 { // the second ingress: its list is old when it is sent
			close(reading)
			<-read
		}
		return list, nil
	}}
	end := func(n byte) {
		mu.Lock()
		backlog = append(backlog, Ended{ID: keyID(n), Until: until})
		mu.Unlock()
		iss.End(keyID(n), until)
	}
	r.opts.Issuer = iss
	r.answer(ipA)
	r.start("127.0.0.1:1")
	eventually(t, "the keys at the first", func() bool { return names(issuerSession(a, 1), OpIssuerKeys) >= 0 })
	r.change(ipA, ipB)
	<-reading
	end(2) // while the second reads its backlog
	eventually(t, "the used key at the first", func() bool { return names(issuerSession(a, 1), keyID(2)) >= 0 })
	close(read)
	eventually(t, "the used key at the second", func() bool { return names(issuerSession(b, 1), keyID(2)) >= 0 })
	end(3)
	for _, f := range []*fakeIngress{a, b} {
		eventually(t, "a key used later", func() bool { return names(issuerSession(f, 1), keyID(3)) >= 0 })
		lines := issuerSession(f, 1)
		if first, keys := names(lines, keyID(1)), names(lines, OpIssuerKeys); first < 0 || keys < first {
			t.Fatalf("%s: the backlog is not before the keys: %q", f.addr, lines)
		}
	}
	// A session that comes back has them all in its backlog.
	closeSession(b.granted()[0])
	eventually(t, "the keys on the new session", func() bool { return names(issuerSession(b, 2), OpIssuerKeys) >= 0 })
	lines := issuerSession(b, 2)
	for n := byte(1); n <= 3; n++ {
		if at := names(lines, keyID(n)); at < 0 || at > names(lines, OpIssuerKeys) {
			t.Fatalf("key %d is not before the keys: %q", n, lines)
		}
	}
}

// The 90 s of an outage go on when only the way of dialling changes.
func TestAnOutageGoesOnWhenTheNameResolves(t *testing.T) {
	r := newRig(t, ipA)
	a := r.ingress(ipA)
	a.refuse.Store(true)
	r.answer()
	c, err := claimerFromEnv(r.opts)
	if err != nil {
		t.Fatal(err)
	}
	var clock atomic.Int64
	c.addr, c.lookupEvery, c.firstBackoff = a.addr, 10*time.Millisecond, 5*time.Millisecond
	c.now = func() time.Time { return time.Unix(1_800_000_000+clock.Load(), 0) }
	r.run(c)
	eventually(t, "the first failure", func() bool { return r.said("no claim on public-ingress; dialling") == 1 })
	clock.Add(60)
	r.change(ipA)
	if r.said("level=WARN") != 0 {
		t.Fatalf("a WARN after 60 s: %s", r.logs)
	}
	clock.Add(30)
	eventually(t, "the WARN after 90 s", func() bool { return r.said("still no claim") == 1 })
	if r.said("no claim on public-ingress; dialling") != 1 {
		t.Fatalf("the outage began again: %s", r.logs)
	}
}

func TestTheDefaultResolverAndTempo(t *testing.T) {
	r := newRig(t, ipA)
	r.opts.Resolver = nil
	c, err := claimerFromEnv(r.opts)
	if err != nil {
		t.Fatal(err)
	}
	if c.resolver != net.DefaultResolver || c.lookupEvery != 30*time.Second || c.sessionHost != sessionName || c.port != r.port {
		t.Fatalf("%v %v %q %q", c.resolver, c.lookupEvery, c.sessionHost, c.port)
	}
}
