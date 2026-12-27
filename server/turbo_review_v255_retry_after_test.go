package server

// Review of v2.5.5: the seconds that a 429 tells in Retry-After are the ones that there are to wait (I27).

import (
	"fmt"
	"math/rand/v2"
	"strconv"
	"testing"
	"time"
)

// I27: with a window (CIS) longer than the 5 s of a block, an IP that has used up its CII is told to wait until the next
// window. It was told those 5 s: the request after them was refused again and blocked it for 5 s more, which could go
// into the new window. The block is still of 5 s, so an IP that comes back before its time gets an answer, not its
// connection closed. With the default limits nothing changes.
func TestR255_I27_AWindowLongerThanTheBlock(t *testing.T) {
	type moment struct {
		after  time.Duration // Since its first request
		closed bool          // Whether it is blocked then: its new connections are closed
		passed int           // How many of its requests get through, one after another, until one is refused
		wait   string        // Retry-After of that one
	}
	for name, test := range map[string]struct {
		CIL, CIS time.Duration
		CII      int64
		moments  []moment
	}{
		"the defaults": {10 * time.Second, time.Second, 100, []moment{
			{0, false, 100, "5"},
			{2500 * time.Millisecond, true, 0, "3"},
			{5 * time.Second, false, 499, "5"},
		}},
		"one that waits what it is told": {60 * time.Second, 12 * time.Second, 200, []moment{
			{0, false, 200, "12"},
			{12 * time.Second, false, 199, "12"}, // The one refused counted
		}},
		"one that doesn't wait": {60 * time.Second, 12 * time.Second, 200, []moment{
			{0, false, 200, "12"},
			{time.Second, true, 0, "11"},
			{4999 * time.Millisecond, true, 0, "8"}, // 7.001 s
			{5 * time.Second, false, 0, "7"},
			{10 * time.Second, false, 0, "5"}, // The window ends in 2 s, and this block in 5
			{12 * time.Second, true, 0, "3"},
			{15 * time.Second, false, 197, "9"},
		}},
		"the longest window, with a shorter CIL": {10 * time.Second, 50 * time.Second, 1000, []moment{
			{0, false, 1000, "50"},
			{30 * time.Second, false, 0, "20"},
			{50 * time.Second, false, 1000, "50"}, // Another count: nothing of the one before
		}},
		"the count ends before a window with room": {2 * time.Second, 6 * time.Second, 100, []moment{
			{0, false, 100, "6"},
			{6 * time.Second, false, 100, "6"},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			initForTest(t)
			r250KeepLimits(t)
			serverRequestLimits.CIL.Store(int64(test.CIL))
			serverRequestLimits.CIS.Store(int64(test.CIS))
			serverRequestLimits.CII.Store(test.CII)
			clock, handler := r255Clock(t), serverHandlerFn(false)
			start := *clock
			for _, moment := range test.moments {
				*clock = start + int64(moment.after)
				closed, _ := ipBlocked(clientOf("198.51.100.1:40000"))
				passed, rec := 0, serveFrom(handler, "198.51.100.1")
				for ; rec.code == 200 && passed <= moment.passed; rec = serveFrom(handler, "198.51.100.1") {
					passed++
				}
				if wait := rec.header.Get("Retry-After"); closed != moment.closed || passed != moment.passed || rec.code != 429 || wait != moment.wait {
					t.Errorf("%v after its first request: blocked %v, %d of its requests pass, and then %d with Retry-After %q; expected %v, %d and 429 with %q", moment.after, closed, passed, rec.code, wait, moment.closed, moment.passed, moment.wait)
				}
			}
		})
	}
}

// I27: whatever the limits are, also changed from the panel halfway through a count, an IP that waits what Retry-After
// says gets through, and one that waits a second less doesn't.
func TestR255_I27_WhoWaitsWhatItSaysGetsThrough(t *testing.T) {
	initForTest(t)
	r250KeepLimits(t)
	clock, random := r255Clock(t), rand.New(rand.NewPCG(255, 27))
	change := func() { // To some that the panel takes: CII from 1 to 1000, and CIS (10 ms to 50 s) from CII to 66 times CII
		cii := int64(1) << random.Int64N(10)
		cii += random.Int64N(cii)
		least, most := max(10, cii), min(50000, 66*cii)
		serverRequestLimits.CII.Store(cii)
		serverRequestLimits.CIS.Store((least + random.Int64N(most-least+1)) * int64(time.Millisecond))
		serverRequestLimits.CIL.Store((1000 + random.Int64N(60000)) * int64(time.Millisecond))
	}
	refusals, longer, afterAChange := 0, 0, 0
	for i := range 600 {
		change()
		client, changed := clientOf(fmt.Sprintf("198.51.%d.%d", i>>8, i&255)), false
		for range 8 {
			for range random.Int64N(2*serverRequestLimits.CII.Load() + 2) {
				refused, wait := perIPRejected(client, true)
				if !refused {
					continue
				}
				entry := limiterReference(client.key)
				passes := func(seconds int64) bool { // That many seconds later, without touching what it has counted
					now, blockedUntil, windowStart, requestCount := *clock, entry.blockedUntil, entry.windowStart, entry.requestCount
					*clock += seconds * int64(time.Second)
					refused, _ := perIPRejected(client, true)
					*clock, entry.blockedUntil, entry.windowStart, entry.requestCount = now, blockedUntil, windowStart, requestCount
					return !refused
				}
				if refusals++; !passes(wait) || passes(wait-1) {
					t.Fatalf("CIL %v, CIS %v and CII %d (changed halfway: %v): told to wait %d s, a request passes then: %v, and a second before: %v",
						time.Duration(serverRequestLimits.CIL.Load()), time.Duration(serverRequestLimits.CIS.Load()), serverRequestLimits.CII.Load(), changed, wait, passes(wait), passes(wait-1))
				}
				if wait > 5 {
					if longer++; changed {
						afterAChange++
					}
				}
				break
			}
			*clock += random.Int64N(2 * max(int64(5*time.Second), serverRequestLimits.CIS.Load()))
			if random.IntN(4) == 0 {
				change()
				changed = true
			}
		}
	}
	if refusals < 1000 || longer < 300 || afterAChange < 100 {
		t.Errorf("%d refusals, %d with more than 5 s to wait and %d of these after a change: the test proves too little", refusals, longer, afterAChange)
	}
}

// I27: a block under way when its limits are taken off (0, which counts as none) has only its own end to wait for.
func TestR255_I27_ABlockWithoutLimits(t *testing.T) {
	initForTest(t)
	r250KeepLimits(t)
	clock, client := r255Clock(t), clientOf("198.51.100.1:40000")
	serverRequestLimits.CIS.Store(int64(50 * time.Second))
	serverRequestLimits.CII.Store(1000)
	for range 1000 {
		perIPRejected(client, true)
	}
	if refused, wait := perIPRejected(client, true); !refused || wait != 50 {
		t.Fatalf("one over the limit: refused %v, %d s to wait; expected true and 50", refused, wait)
	}
	*clock += int64(2 * time.Second)
	for _, limits := range [][2]int64{{0, 1000}, {int64(50 * time.Second), 0}, {0, 0}} {
		serverRequestLimits.CIS.Store(limits[0])
		serverRequestLimits.CII.Store(limits[1])
		if refused, wait := perIPRejected(client, true); !refused || wait != 3 {
			t.Errorf("CIS %v and CII %d, 2 s after the block began: refused %v, %d s to wait; expected true and 3", time.Duration(limits[0]), limits[1], refused, wait)
		}
	}
	*clock += int64(3 * time.Second)
	if refused, wait := perIPRejected(client, true); refused {
		t.Errorf("without limits, once the block has ended: refused, %d s to wait", wait)
	}
}

// I27: the logins of an IPv6 address may be blocked twice, for the failures of its /64 and for those of its /48. It was
// told what was left of the block of its /64, and once it ended the one of its /48 refused its login; now, the longer one.
func TestR255_I27_BothBlocksOfALogin(t *testing.T) {
	initForTest(t)
	password := useTestPassword(t)
	handler := serverHandlerFn(false)
	const ip = "2001:db8:27:1::7"
	login := func() (int, int64) {
		rec := loginFrom(handler, "["+ip+"]", "Turbo", password)
		wait, _ := strconv.ParseInt(rec.header.Get("Retry-After"), 10, 64)
		return rec.code, wait
	}
	type limit struct {
		block, inFlight int // The seconds left of its block, and its logins being checked
	}
	for name, test := range map[string]struct {
		client, network limit
		wait            int64
	}{
		"its /48's is longer":                          {limit{60, 0}, limit{240, 0}, 240},
		"its /64's is longer":                          {limit{240, 0}, limit{60, 0}, 240},
		"only its /64's":                               {limit{60, 0}, limit{}, 60},
		"only its /48's":                               {limit{}, limit{60, 0}, 60},
		"its /48's, with five of its logins checked":   {limit{0, 5}, limit{60, 0}, 60},
		"its /64's, with twenty of its /48 checked":    {limit{60, 0}, limit{0, 20}, 60},
		"a block that ends before the logins checked":  {limit{1, 0}, limit{0, 20}, 2},
		"no block, but five of its logins are checked": {limit{0, 5}, limit{}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			blocks := func(passed int64) { // As they are once that many seconds have passed
				loginFailuresMutex.Lock()
				defer loginFailuresMutex.Unlock()
				clear(loginTrusted) // The logins of a client that has signed in don't count for its /48
				for i, limit := range []limit{test.client, test.network} {
					failures := &loginFailures{inFlight: limit.inFlight}
					if limit.block > 0 { // Some less, as the seconds are rounded up
						failures.blockedUntil = time.Now().Add(time.Duration(int64(limit.block)-passed)*time.Second - 100*time.Millisecond)
					}
					loginFailuresByIP[loginLimitsLocked(ip)[i].key] = failures
				}
			}
			blocks(0)
			code, wait := login()
			if code != 429 || wait > test.wait || wait < test.wait-test.wait/10 { // A slow machine
				t.Errorf("a login gets %d with Retry-After %d; expected 429 with %d", code, wait, test.wait)
			}
			if test.client.inFlight+test.network.inFlight > 0 {
				return // They are never checked here
			}
			if blocks(wait); true {
				if code, wait := login(); code != 200 {
					t.Errorf("a login that waits what it is told gets %d with Retry-After %d; expected 200", code, wait)
				}
			}
		})
	}
}
