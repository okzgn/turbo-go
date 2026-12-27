package server

// Review of v2.5.5: how many requests of a client the limiter lets through (B2).

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// r255Clock gives the limiters a clock of the test, in nanoseconds, which only moves when the test moves it: with atomic,
// if it has servers, which look at it whenever a connection comes.
func r255Clock(t *testing.T) *int64 {
	clock, previous := int64(100*time.Second), monotonicNow
	monotonicNow = func() int64 { return atomic.LoadInt64(&clock) }
	t.Cleanup(func() { monotonicNow = previous })
	return &clock
}

// B2: t after its first request, an IP has had CII × (⌊t/CIS⌋ + 1) requests at most, and it can have all of them,
// whatever CIL is. Its count started again when CIL had passed, also halfway through a window of CIS, which gave its CII
// requests once more: up to 50 times the limit got through with a CIL less than CIS. The periodic cleaning, which forgets
// the counts that have ended, did the same. A count has now whole windows, as few as CIL needs, and what an IP doesn't use
// of one window it can use in the next ones of the same count.
func TestR255_B2_TheLimitIsCIIPerCIS(t *testing.T) {
	initForTest(t)
	r250KeepLimits(t)
	clock, clients := r255Clock(t), 0
	for _, limits := range [][4]int64{ // CIL and CIS, in milliseconds, CII, and the windows that a count has
		{10000, 1000, 100, 10}, // The defaults
		{10000, 50000, 10, 1},  // A window longer than the default CIL
		{1000, 50000, 10, 1},   // The least CIL, and the longest window
		{10000, 10001, 10, 1},  // About the same
		{10000, 10000, 10, 1},
		{10000, 9999, 10, 2},
		{10000, 3000, 10, 4}, // CIL is three windows and part of another
		{1000, 66, 1, 16},
	} {
		cil, cis, cii := limits[0]*int64(time.Millisecond), limits[1]*int64(time.Millisecond), limits[2]
		serverRequestLimits.CIL.Store(cil)
		serverRequestLimits.CIS.Store(cis)
		serverRequestLimits.CII.Store(cii)
		var moments []int64 // When to send one more than what is allowed: around the end of each window and of each CIL
		for _, every := range []int64{cil, cis} {
			for moment := every; moment <= 3*max(cil, cis); moment += every {
				moments = append(moments, moment-1, moment, moment+1)
			}
		}
		for _, cleaning := range []bool{false, true} {
			passes := func(client clientAddress) bool {
				if cleaning {
					cleanIPReferences()
				}
				return !perIPNotAvailable(client, true)
			}
			another := func() clientAddress { // It has had a count, which ended a while ago
				clients++
				client := clientOf(fmt.Sprintf("198.51.%d.%d", clients>>8, clients&255))
				passes(client)
				*clock += 2*(cil+cis) + cis/3
				return client
			}
			check := func(moment int64) bool {
				client, start, sent := another(), *clock, 0
				for window := int64(0); window*cis <= moment; window++ {
					*clock = start + window*cis
					for range cii {
						if sent++; !passes(client) {
							t.Errorf("CIL %d, CIS %d and CII %d, with the cleaning %v: the request %d was refused %v after the first; expected %d in each window", limits[0], limits[1], cii, cleaning, sent, time.Duration(*clock-start), cii)
							return false
						}
					}
				}
				*clock = start + moment
				if passes(client) {
					t.Errorf("CIL %d, CIS %d and CII %d, with the cleaning %v: one more than the %d allowed got through %v after the first", limits[0], limits[1], cii, cleaning, sent, time.Duration(moment))
					return false
				}
				return true
			}
			for _, moment := range moments {
				if !check(moment) {
					break
				}
			}
			for after, allowed := range map[int64]int64{limits[3]*cis - 1: limits[3]*cii - 1, limits[3] * cis: cii} { // One request, and then all it can
				client, passed := another(), int64(0)
				passes(client)
				for *clock += after; passed <= allowed && passes(client); {
					passed++
				}
				if passed != allowed {
					t.Errorf("CIL %d, CIS %d and CII %d, with the cleaning %v: %v after its only request, %d more of a client pass; expected %d", limits[0], limits[1], cii, cleaning, time.Duration(after), passed, allowed)
				}
			}
		}
	}
}

// B2: a CIL less than CIS is neither refused nor changed, from the panel or in turbo.config; each window of CIS is then
// a count.
func TestR255_B2_ACILLessThanCIS(t *testing.T) {
	dir := initForTest(t)
	r250KeepLimits(t)
	logs := captureLog(t)
	for _, step := range [][2]string{{"CIS", "6600"}, {"CII", "200"}, {"CIS", "10000"}, {"CIL", "1000"}} {
		if ok, message := setting(step[0], step[1]); !ok {
			t.Fatalf("set%s %s: %q", step[0], step[1], message)
		}
	}
	if !saveDefaultConfig() {
		t.Fatal("turbo.config couldn't be saved")
	}
	configFileStamp = configStamp{}
	updateSettings(false)
	if saved := savedConfig(t, dir)["."]; saved["CIL"] != "1000" || saved["CIS"] != "10000" || saved["CII"] != "200" {
		t.Errorf("turbo.config has CIL %v, CIS %v and CII %v; expected 1000, 10000 and 200", saved["CIL"], saved["CIS"], saved["CII"])
	}
	if cil, cis := serverRequestLimits.CIL.Load(), serverRequestLimits.CIS.Load(); cil != int64(time.Second) || cis != int64(10*time.Second) || strings.Contains(logs.String(), " of turbo.config is ") {
		t.Errorf("turbo.config read again: CIL %v and CIS %v; expected 1s and 10s, without a warning:\n%s", time.Duration(cil), time.Duration(cis), logs.String())
	}

	clock, handler := r255Clock(t), serverHandlerFn(false)
	start := *clock
	for _, moment := range []struct {
		after  time.Duration
		passed int
		wait   string // Until the next window or, if it is later, the end of the block of 5 s (I27)
	}{{0, 200, "10"}, {8 * time.Second, 0, "5"}, {20 * time.Second, 200, "10"}} { // The refusal at 8 s blocks it until 13 s
		*clock = start + int64(moment.after)
		passed, rec := 0, serveFrom(handler, "198.51.100.1")
		for ; rec.code == 200 && passed <= moment.passed; rec = serveFrom(handler, "198.51.100.1") {
			passed++
		}
		if passed != moment.passed || rec.code != 429 || rec.header.Get("Retry-After") != moment.wait {
			t.Errorf("%v after its first request, %d of a client pass, and then %d with Retry-After %q; expected %d, 429 and %s", moment.after, passed, rec.code, rec.header.Get("Retry-After"), moment.passed, moment.wait)
		}
	}
}
