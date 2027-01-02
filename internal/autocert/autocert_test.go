package autocert

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"turbo/internal/testtools/fakeacme"
)

func expiresSoon(leaf *x509.Certificate, now time.Time) bool {
	return leaf.NotAfter.Sub(now) < min(14*24*time.Hour, leaf.NotAfter.Sub(leaf.NotBefore)/4)
}

// serve answers the challenges on HTTP, except for the names in notHTTP, and on TLS if withTLS.
func serve(t *testing.T, ca *fakeacme.Authority, challenges *Challenges, notHTTP map[string]bool, withTLS bool) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer, found := challenges.HTTP(r.Host, strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/"))
		if !found || notHTTP[r.Host] {
			http.Error(w, "", 404)
			return
		}
		fmt.Fprint(w, answer)
	}))
	t.Cleanup(server.Close)
	ca.HTTPAddr = server.Listener.Addr().String()
	if withTLS {
		listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{NextProtos: []string{TLSProtocol}, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if cert := challenges.TLS(hello.ServerName); cert != nil {
				return cert, nil
			}
			return nil, errors.New("none")
		}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		go func() {
			for {
				connection, err := listener.Accept()
				if err != nil {
					return
				}
				go func(connection net.Conn) { _ = connection.(*tls.Conn).Handshake(); connection.Close() }(connection)
			}
		}()
		ca.TLSAddr = listener.Addr().String()
	}
}

func newIssuer(t *testing.T, ca *fakeacme.Authority, challenges *Challenges) *Issuer {
	client := NewClient(ca.URL, "test")
	client.PollInterval = 20 * time.Millisecond
	account, _, err := NewAccount(context.Background(), client, "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	return &Issuer{Client: client, Account: account, Challenges: challenges, TLSReady: func() bool { return ca.TLSAddr != "" }}
}

func numbered(count int) (names []string) {
	for i := range count {
		names = append(names, fmt.Sprintf("s%02d.example.com", i))
	}
	return names
}

func TestObtainLeavesOutOnlyWhatFails(t *testing.T) {
	ca, challenges := fakeacme.New(), &Challenges{}
	defer ca.Close()
	serve(t, ca, challenges, map[string]bool{"s07.example.com": true, "s09.example.com": true}, true)
	ca.Refused["s07.example.com"] = true // s09 only fails by HTTP
	issuer := newIssuer(t, ca, challenges)
	start := time.Now()
	issued, failed, err := issuer.Obtain(context.Background(), Order{Names: numbered(60)})
	if err != nil || issued == nil {
		t.Fatal(err, failed)
	}
	t.Log(time.Since(start), failed)
	if len(issued.Leaf.DNSNames) != 59 || len(failed) != 1 || len(ca.Orders) != 3 || len(ca.Orders[2].Names) != 59 {
		t.Errorf("%d names, failed %v, %d orders", len(issued.Leaf.DNSNames), failed, len(ca.Orders))
	}
	for key, count := range ca.Validations {
		if count != 1 {
			t.Errorf("%s validated %d times", key, count)
		}
	}
	if len(ca.Validations) != 62 {
		t.Errorf("%d validations", len(ca.Validations))
	}
	if challenges.active.Load() != 0 || len(challenges.http)+len(challenges.tls) != 0 {
		t.Error("challenges left")
	}
	if issued.Renew == nil {
		t.Error("no ARI")
	}
}

func TestObtainWithoutAnythingNew(t *testing.T) {
	ca, challenges := fakeacme.New(), &Challenges{}
	defer ca.Close()
	serve(t, ca, challenges, nil, false)
	issuer := newIssuer(t, ca, challenges)
	first, _, err := issuer.Obtain(context.Background(), Order{Names: numbered(3)})
	if err != nil {
		t.Fatal(err)
	}
	ca.Refused["bad.example.org"] = true
	current := &Certificate{CA: ca.URL, Leaf: first.Leaf}
	issued, failed, err := issuer.Obtain(context.Background(), Order{Names: append(numbered(3), "bad.example.org"), Replaces: current, Have: first.Leaf.DNSNames})
	if issued != nil || err != nil || len(failed) != 1 || len(ca.Issued) != 1 {
		t.Errorf("%v %v %v %d", issued, failed, err, len(ca.Issued))
	}
	// And with a good one, it replaces
	issued, failed, err = issuer.Obtain(context.Background(), Order{Names: append(numbered(3), "good.example.com"), Replaces: current, Have: first.Leaf.DNSNames})
	if err != nil || len(failed) != 0 || len(issued.Leaf.DNSNames) != 4 || ca.Orders[len(ca.Orders)-1].Replaces == "" {
		t.Errorf("%v %v %+v", failed, err, ca.Orders)
	}
	// Replaced already: again without it
	issued, _, err = issuer.Obtain(context.Background(), Order{Names: numbered(3), Replaces: current})
	if err != nil || issued == nil || ca.Orders[len(ca.Orders)-1].Replaces != "" {
		t.Errorf("%v %+v", err, ca.Orders)
	}
}

func TestObtainErrors(t *testing.T) {
	ca, challenges := fakeacme.New(), &Challenges{}
	defer ca.Close()
	serve(t, ca, challenges, nil, false)
	issuer := newIssuer(t, ca, challenges)
	ca.Rejected["s01.example.com"] = true
	issued, failed, err := issuer.Obtain(context.Background(), Order{Names: numbered(3)})
	if err != nil || len(issued.Leaf.DNSNames) != 2 || !strings.Contains(failed["s01.example.com"], "forbidden by policy") {
		t.Errorf("%v %v", failed, err)
	}
	for _, name := range numbered(2) {
		ca.Refused[name] = true
	}
	ca.Rejected = map[string]bool{}
	other := newIssuer(t, ca, challenges)
	_, failed, err = other.Obtain(context.Background(), Order{Names: []string{"x.example.com"}})
	if err != nil || len(failed) != 0 {
		t.Errorf("%v %v", failed, err)
	}
	ca.Limited = true
	if _, _, err = issuer.Obtain(context.Background(), Order{Names: numbered(3)}); !RateLimited(err) {
		t.Error(err)
	}
	ca.Limited, ca.Forgotten = false, true
	if _, _, err = issuer.Obtain(context.Background(), Order{Names: numbered(3)}); !AccountGone(err) {
		t.Error(err)
	}
	ca.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, failed, err = issuer.Obtain(ctx, Order{Names: numbered(3)})
	if err == nil || len(failed) != 0 {
		t.Errorf("%v %v", failed, err)
	}
	t.Log(err)
}

func made(group string, shard int, issued time.Time, life time.Duration, names ...string) *Certificate {
	return &Certificate{ID: fmt.Sprint(group, shard, issued.Unix()), Group: group, Shard: shard, Issued: issued, RenewAt: issued.Add(life * 2 / 3), Leaf: &x509.Certificate{DNSNames: names, NotBefore: issued, NotAfter: issued.Add(life)}}
}

func TestPlan(t *testing.T) {
	now, day := time.Now(), 24*time.Hour
	plan := func(wanted []string, state State, certificates ...*Certificate) []Order {
		return Plan(map[string][]string{"g": wanted}, certificates, state, now, expiresSoon)
	}
	if orders := plan(numbered(250), State{}); len(orders) != 3 || len(orders[0].Names) != 100 || len(orders[2].Names) != 50 {
		t.Errorf("%d orders", len(orders))
	}
	current := made("g", 0, now.Add(-10*day), 90*day, numbered(3)...)
	if orders := plan(numbered(3), State{}, current); len(orders) != 0 {
		t.Errorf("nothing to do: %v", orders)
	}
	if orders := plan(numbered(2), State{}, current); len(orders) != 0 {
		t.Errorf("a name taken out asks for nothing: %v", orders)
	}
	orders := plan(numbered(4), State{}, current)
	if len(orders) != 1 || orders[0].Replaces != current || len(orders[0].Names) != 4 || len(orders[0].Have) != 3 {
		t.Errorf("one more: %+v", orders)
	}
	failing := State{Names: map[string]Failure{"s03.example.com": {Count: 1, Next: now.Add(time.Hour)}}}
	if orders = plan(numbered(4), failing, current); len(orders) != 0 {
		t.Errorf("the new one waits: %+v", orders)
	}
	old := made("g", 0, now.Add(-61*day), 90*day, numbered(4)...)
	if orders = plan(numbered(4), failing, old); len(orders) != 1 || len(orders[0].Names) != 3 || orders[0].Have != nil {
		t.Errorf("a renewal without what fails: %+v", orders)
	}
	// What failed stays in the old one
	if orders := plan(numbered(4), failing, old, current); len(orders) != 0 {
		t.Errorf("%+v", orders)
	}
	if orders = plan(numbered(3), State{PausedUntil: now.Add(time.Hour)}); len(orders) != 0 {
		t.Errorf("paused: %+v", orders)
	}
	if orders = plan(numbered(3), State{PausedUntil: now.Add(time.Hour)}, old); len(orders) != 1 {
		t.Errorf("a renewal goes on: %+v", orders)
	}
	due := made("g", 0, now.Add(-time.Hour), 90*day, "a")
	due.RenewAt = now.Add(-time.Minute)
	if orders = plan([]string{"a"}, State{}, due); len(orders) != 0 {
		t.Errorf("just issued: %+v", orders)
	}
	if orders = plan(numbered(3), State{Shards: map[string]Failure{"g/0": {Next: now.Add(time.Hour)}}}); len(orders) != 0 {
		t.Errorf("the certificate waits: %+v", orders)
	}
}

func TestStopAbandonsTheOrder(t *testing.T) {
	ca, challenges := fakeacme.New(), &Challenges{}
	defer ca.Close()
	serve(t, ca, challenges, nil, false)
	issuer := newIssuer(t, ca, challenges)
	blocked := make(chan struct{})
	stuck := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-blocked }))
	defer stuck.Close()
	defer close(blocked)
	ca.HTTPAddr = stuck.Listener.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, failed, err := issuer.Obtain(ctx, Order{Names: numbered(3)}); err == nil || len(failed) != 0 || time.Since(start) > 3*time.Second {
		t.Errorf("%v %v %v", failed, err, time.Since(start))
	}
	if challenges.active.Load() != 0 {
		t.Error("challenges left")
	}
	for _, name := range numbered(3) { // The CA counts those left pending
		if status := ca.Statuses()[name]; status != "deactivated" {
			t.Errorf("%s is left %s", name, status)
		}
	}
}

// A CA may not use the validations of an order in the next one: what worked for a name has to work again.
func TestObtainWhenTheValidationsAreNotUsedAgain(t *testing.T) {
	ca, challenges := fakeacme.New(), &Challenges{}
	defer ca.Close()
	serve(t, ca, challenges, nil, false)
	ca.OnlyOnce, ca.Refused["s01.example.com"] = true, true
	issued, failed, err := newIssuer(t, ca, challenges).Obtain(context.Background(), Order{Names: numbered(3)})
	if err != nil || issued == nil || len(issued.Leaf.DNSNames) != 2 || len(failed) != 1 {
		t.Errorf("%v %v %v", issued, failed, err)
	}
}

// The clock was ahead when something failed, and it was put right: it doesn't wait for years.
func TestPlanAfterTheClockGoesBack(t *testing.T) {
	now := time.Now()
	ahead := Failure{Count: 1, At: now.AddDate(3, 0, 0), Next: now.AddDate(3, 0, 1)}
	for _, state := range []State{{Names: map[string]Failure{"a": ahead}}, {Shards: map[string]Failure{"g/0": ahead}}, {PausedUntil: now.AddDate(3, 0, 0)}} {
		if orders := Plan(map[string][]string{"g": {"a"}}, nil, state, now, expiresSoon); len(orders) != 1 {
			t.Errorf("%+v: %d orders", state, len(orders))
		}
	}
}

// Let's Encrypt refuses the whole order if the certificate that it replaces is of another account, or shares no name.
func TestObtainWhenTheReplacedOneIsNotAccepted(t *testing.T) {
	ca, challenges := fakeacme.New(), &Challenges{}
	defer ca.Close()
	serve(t, ca, challenges, nil, false)
	first, _, err := newIssuer(t, ca, challenges).Obtain(context.Background(), Order{Names: numbered(3)})
	if err != nil {
		t.Fatal(err)
	}
	current := &Certificate{CA: ca.URL, Leaf: first.Leaf}
	for _, names := range [][]string{numbered(3), {"new.example.com"}} {
		if issued, failed, err := newIssuer(t, ca, challenges).Obtain(context.Background(), Order{Names: names, Replaces: current}); err != nil || issued == nil {
			t.Errorf("%v: %v %v", names, failed, err)
		}
	}
}

func TestObtainLeavesOutTwoNamesRefused(t *testing.T) {
	ca, challenges := fakeacme.New(), &Challenges{}
	defer ca.Close()
	serve(t, ca, challenges, nil, false)
	ca.Rejected["s00.example.com"], ca.Rejected["s02.example.com"] = true, true
	issued, failed, err := newIssuer(t, ca, challenges).Obtain(context.Background(), Order{Names: numbered(4)})
	if err != nil || issued == nil || len(issued.Leaf.DNSNames) != 2 || len(failed) != 2 {
		t.Errorf("%v %v", failed, err)
	}
}

// A name that failed too much, or so many times in a row that the CA paused it, doesn't stop the others, however many.
func TestObtainLeavesOutTheNamesAtTheirLimit(t *testing.T) {
	ca, challenges := fakeacme.New(), &Challenges{}
	defer ca.Close()
	serve(t, ca, challenges, nil, false)
	ca.Paused["s00.example.com"], ca.Paused["s01.example.com"] = true, true
	for _, name := range numbered(10)[2:] {
		ca.Refused[name], ca.Validations[name+" http-01"] = true, 5
	}
	issued, failed, err := newIssuer(t, ca, challenges).Obtain(context.Background(), Order{Names: numbered(12)})
	if err != nil || issued == nil || len(issued.Leaf.DNSNames) != 2 || len(failed) != 10 || !strings.Contains(failed["s01.example.com"], "temporarily prevented") {
		t.Errorf("%v %v", failed, err)
	}
}

// A private CA gives certificates of a day: they have to be renewed before they expire.
func TestPlanRenewsShortCertificatesInTime(t *testing.T) {
	now := time.Now()
	for _, life := range []time.Duration{time.Hour, 24 * time.Hour, 6 * 24 * time.Hour} {
		current := made("g", 0, now.Add(-life*4/5), life, "a")
		if orders := Plan(map[string][]string{"g": {"a"}}, []*Certificate{current}, State{}, now, expiresSoon); len(orders) != 1 {
			t.Errorf("of %v, with a fifth left: %d orders", life, len(orders))
		}
	}
}

// After many failures in a row, the next try comes before the certificate expires.
func TestNextFailureOfWhatIsAboutToExpire(t *testing.T) {
	now, day := time.Now(), 24*time.Hour
	for _, one := range []struct {
		count  int
		expiry time.Time
		wait   time.Duration
	}{
		{0, now.Add(time.Hour), 15 * time.Minute}, {9, now.Add(time.Hour), time.Hour}, {9, now.Add(day), 6 * time.Hour}, {9, now.Add(-day), 6 * time.Hour},
		{9, now.Add(20 * day), day}, {9, now.Add(-20 * day), day}, {9, time.Time{}, day},
	} {
		if next := NextFailure(Failure{Count: one.count}, now, "", one.expiry); next.Next.Sub(now) != one.wait {
			t.Errorf("%+v: it waits %v", one, next.Next.Sub(now))
		}
	}
}

// Let's Encrypt looks at the CAA records again when the order is finalized: who forbids it doesn't stop the others, whether
// the answer says it or the order does afterwards.
func TestObtainLeavesOutTheNameThatItsCAARecordForbids(t *testing.T) {
	for _, processing := range []int{0, 2} {
		ca, challenges := fakeacme.New(), &Challenges{}
		defer ca.Close()
		serve(t, ca, challenges, nil, false)
		ca.CAA["s01.example.com"], ca.Processing = true, processing
		issued, failed, err := newIssuer(t, ca, challenges).Obtain(context.Background(), Order{Names: numbered(3)})
		if err != nil || issued == nil || len(issued.Leaf.DNSNames) != 2 || !strings.Contains(failed["s01.example.com"], "prevents issuance") {
			t.Errorf("processing %d: %v %v", processing, failed, err)
		}
	}
}

// Other CAs take their time: the order is being processed, and then the certificate isn't there yet.
func TestObtainFromASlowAuthority(t *testing.T) {
	ca, challenges := fakeacme.New(), &Challenges{}
	defer ca.Close()
	serve(t, ca, challenges, nil, false)
	ca.Processing = 3
	if issued, failed, err := newIssuer(t, ca, challenges).Obtain(context.Background(), Order{Names: numbered(3)}); err != nil || issued == nil || len(failed) != 0 {
		t.Errorf("%v %v", failed, err)
	}
}

func TestObtainLeavesOutWhatOnlyTheDNSValidates(t *testing.T) {
	ca, challenges := fakeacme.New(), &Challenges{}
	defer ca.Close()
	serve(t, ca, challenges, nil, false)
	ca.OnlyDNS["s01.example.com"] = true
	issued, failed, err := newIssuer(t, ca, challenges).Obtain(context.Background(), Order{Names: numbered(3)})
	if err != nil || issued == nil || len(issued.Leaf.DNSNames) != 2 || !strings.Contains(failed["s01.example.com"], "offers no validation") {
		t.Errorf("%v %v", failed, err)
	}
}

func TestPlanAsksFirstForWhatExpiresFirst(t *testing.T) {
	now, day := time.Now(), 24*time.Hour
	certificates := []*Certificate{made("b", 0, now.Add(-80*day), 90*day, "b"), made("c", 0, now.Add(-85*day), 90*day, "c"), made("d", 0, now.Add(-day*2), 90*day, "d")}
	var asked []string
	for _, order := range Plan(map[string][]string{"a": {"a"}, "b": {"b"}, "c": {"c"}, "d": {"d", "new"}}, certificates, State{}, now, expiresSoon) {
		asked = append(asked, order.Group)
	}
	if strings.Join(asked, "") != "cbad" {
		t.Errorf("%q", asked)
	}
}

func TestPlanKeepsEachNameInItsCertificate(t *testing.T) {
	now, day := time.Now(), 24*time.Hour
	certificates := []*Certificate{made("g", 1, now.Add(-day*2), 90*day, "y", "z"), made("g", 0, now.Add(-day*2), 90*day, numbered(3)...)}
	wanted := append(numbered(3), "new", "y", "z")
	orders := Plan(map[string][]string{"g": wanted}, certificates, State{}, now, expiresSoon)
	if len(orders) != 1 || orders[0].Shard != 0 || strings.Join(orders[0].Names, ",") != "new,s00.example.com,s01.example.com,s02.example.com" {
		t.Errorf("%+v", orders)
	}
}

// An authority as step-ca: a validation that failed leaves its authorization pending, no validation is used again, and a
// refusal doesn't say of which name. One bad name doesn't stop the others there either.
func TestObtainFromAnAuthorityThatSaysLess(t *testing.T) {
	ca, challenges := fakeacme.New(), &Challenges{}
	defer ca.Close()
	serve(t, ca, challenges, nil, false)
	ca.OnlyOnce, ca.KeepsPending, ca.Unnamed = true, true, true
	ca.Refused["s01.example.com"], ca.Rejected["s02.example.com"], ca.Rejected["s03.example.com"] = true, true, true
	issued, failed, err := newIssuer(t, ca, challenges).Obtain(context.Background(), Order{Names: numbered(6)})
	if err != nil || issued == nil || len(issued.Leaf.DNSNames) != 3 {
		t.Fatalf("%v %v", failed, err)
	}
	if len(failed) != 3 || !strings.Contains(failed["s01.example.com"], "refused by the test") || !strings.Contains(failed["s02.example.com"], "will not issue") || failed["s03.example.com"] == "" {
		t.Errorf("%q", failed)
	}
}

// What the authority never decides fails for its name only, and once for all of them, not one after another.
func TestObtainWithoutTheNamesThatTheAuthorityDoesNotDecide(t *testing.T) {
	ca, challenges := fakeacme.New(), &Challenges{}
	defer ca.Close()
	serve(t, ca, challenges, nil, false)
	ca.Silent["s01.example.com"], ca.Silent["s02.example.com"] = true, true
	issuer := newIssuer(t, ca, challenges)
	issuer.Client.PollTimeout = time.Second
	start := time.Now()
	issued, failed, err := issuer.Obtain(context.Background(), Order{Names: numbered(4)})
	if err != nil || issued == nil || len(issued.Leaf.DNSNames) != 2 || len(failed) != 2 || !strings.Contains(failed["s01.example.com"], "in time") {
		t.Errorf("%q %v", failed, err)
	}
	if took := time.Since(start); took > 4*time.Second {
		t.Errorf("it took %v", took)
	}
}

func TestTheLimitOfADomainIsNotOfTheAccount(t *testing.T) {
	ca, challenges := fakeacme.New(), &Challenges{}
	defer ca.Close()
	serve(t, ca, challenges, nil, false)
	ca.Crowded["example.com"] = true
	if _, failed, err := newIssuer(t, ca, challenges).Obtain(context.Background(), Order{Names: numbered(3)}); err == nil || RateLimited(err) || len(failed) != 0 {
		t.Errorf("%v %v", failed, err)
	}
	ca.Limited = true
	if _, _, err := newIssuer(t, ca, challenges).Obtain(context.Background(), Order{Names: numbered(3)}); !RateLimited(err) {
		t.Errorf("%v", err)
	}
}
