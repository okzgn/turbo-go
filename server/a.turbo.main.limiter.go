/*
Turbo - An HTTP web server with a visual management interface.
Copyright (C) 2026 OKZGN

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please visit one of the following:
- https://okzgn.com/#contact
- https://okzgn.github.io/#contact
*/

package server

// The limits of the requests: those of each client (its IP, or the /64 of an IPv6 one) and the one of the whole server.

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"turbo/customNetHttp"
)

// connHandler closes new connections from a blocked IP. Requests are counted, and answered with 429, in the handler
// (rateLimited).
func connHandler(conn net.Conn, connState customNetHttp.ConnState) {
	if connState != customNetHttp.StateNew {
		return
	}

	if blocked, _ := ipBlocked(clientOf(conn.RemoteAddr().String())); blocked {
		_ = conn.Close() // Refused: an error changes nothing
	}
}

// ipBlocked reports whether the client is denied or blocked by the limiter, and the seconds left. It counts no request.
func ipBlocked(client clientAddress) (bool, int64) {
	nowUnix := time.Now().Unix() // Denials are dates, saved in turbo.config
	if until := deniedUntil(client); until > nowUnix {
		return true, until - nowUnix
	}
	ipRef, found := ipReferences.Load(client.key)
	if !found {
		return false, 0
	}
	ipData := ipRef.(*IPReference)
	ipData.mutex.Lock()
	defer ipData.mutex.Unlock()
	if left := ipData.blockedUntil - monotonicNow(); left > 0 {
		return true, (left + int64(time.Second) - 1) / int64(time.Second)
	}
	return false, 0
}

// rateLimited counts a request of the client in the per-IP and global limiters. status is 0, or that of the rejection
// (429 for the IP, 503 for the whole server).
func rateLimited(client clientAddress) (status int, retryAfter int64) {
	if rejected, retryAfter := perIPRejected(client); rejected {
		return 429, retryAfter
	}
	if globalRateExceeded() {
		return 503, 1
	}
	return 0, 0
}

// The limiters use the monotonic clock: a wall clock moved back neither blocks clients nor stretches the windows.
// Denied IPs, saved as dates, keep the wall clock.
var (
	processStart = time.Now()
	monotonicNow = func() int64 { return int64(time.Since(processStart)) } // Nanoseconds; a variable so that tests can move it
)

// monotonicSecond is the second of the monotonic clock, aligned with the seconds of the wall clock at start.
func monotonicSecond() int64 {
	return (monotonicNow() + int64(processStart.Nanosecond())) / int64(time.Second)
}

// globalRateExceeded counts a request for the whole server and reports whether it goes over CGL in the current second.
// A burst across two seconds can reach twice CGL.
func globalRateExceeded() bool {
	return globalRateExceededAt(monotonicSecond())
}

// globalRateExceededAt is globalRateExceeded for a request that read the time now. The second and its count change
// together, and only forwards.
func globalRateExceededAt(now int64) bool {
	limit := globalRequestLimit.Load()
	if limit == 0 {
		return false
	}
	for {
		window := globalRequestWindow.Load()
		second, count := int64(window>>32), int64(window&0xffffffff)
		next := uint64(now)<<32 | 1 // #nosec G115 -- seconds since the process started: positive, and below 2^32 for 136 years
		if now <= second {
			if count > limit {
				return true
			}
			next = window + 1
		}
		if globalRequestWindow.CompareAndSwap(window, next) {
			return int64(next&0xffffffff) > limit
		}
	}
}

// requestLimits are the per-IP limits: CIL (how long a count lasts: countLasts) and CIS (the window of CII requests) in
// nanoseconds, and CII in requests. Atomic: the panel changes them while requests read them.
type requestLimits struct{ CIL, CIS, CII atomic.Int64 }

// countLasts is how long an IP's count lasts, in nanoseconds: CIL, in whole windows of CIS. One that ended halfway
// through a window would give its CII requests again before their time.
func (limits *requestLimits) countLasts() int64 {
	lasts, window := limits.CIL.Load(), limits.CIS.Load()
	if window > 0 {
		lasts = (lasts + window - 1) / window * window
	}
	return lasts
}

func init() {
	serverRequestLimits.CIL.Store(10 * int64(time.Second))
	serverRequestLimits.CIS.Store(int64(time.Second))
	serverRequestLimits.CII.Store(100)
}

// The limiter keeps an entry per client (limiterKey) until its count ends, some 200 bytes each. Beyond
// ipReferenceLimit, a new client shares the entry of its network, an IPv4 /24 or an IPv6 /48, up to an eighth of that
// of those; then that of a /16 or a /32, up to a sixty-fourth; and then the one of all the others (overflowIPKey). So a
// flood of new addresses fills the entries of its own networks first. ipReferenceLimit is a variable so that tests can
// lower it.
var (
	ipReferenceLimit  int64 = 200000
	ipReferenceCounts [limiterLevels]atomic.Int64
)

// limiterLevels are the levels of the entries: a client's own (0), its networks' (1 and 2) and the one of all the
// others (3).
const limiterLevels = 4

const overflowIPKey = "" // No IP has this key

func limiterLevelCap(level int) int64 {
	return max(1, ipReferenceLimit>>(3*level))
}

// limiterNetworkKey is the key of the network of a client's key at level 1 (/24, or an IPv6 /48) or 2 (/16 or /32),
// never equal to a client's; overflowIPKey for the last level, or a key that isn't an address.
func limiterNetworkKey(client string, level int) string {
	if level >= limiterLevels-1 {
		return overflowIPKey
	}
	address, err := netip.ParseAddr(client)
	if prefix, prefixErr := netip.ParsePrefix(client); prefixErr == nil { // An IPv6 client: its /64
		address, err = prefix.Addr(), nil
	}
	if err != nil {
		return overflowIPKey
	}
	bits := [...]int{0, 24, 16}[level]
	if address.Is6() {
		bits = [...]int{0, 48, 32}[level]
	}
	network, _ := address.Prefix(bits)
	return network.String()
}

// limiterKey is the key of an IP in the per-IP limiter and the failed-login limit: an IPv4 address, or the /64 of an
// IPv6 one, the block a client usually gets, so that each address of it isn't a new quota.
func limiterKey(ip string) string {
	address, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	address = address.Unmap().WithZone("")
	if address.Is4() {
		return address.String()
	}
	prefix, _ := address.Prefix(64)
	return prefix.String()
}

// limiterReference returns the entry where a client's key counts: its own, its network's or the shared one
// (ipReferenceLimit).
func limiterReference(key string) *IPReference {
	if ipRef, found := ipReferences.Load(key); found { // Most requests: no entry to allocate
		return ipRef.(*IPReference)
	}
	client, level := key, 0
	for level < limiterLevels-1 && ipReferenceCounts[level].Load() >= limiterLevelCap(level) {
		level++
		if key = limiterNetworkKey(client, level); key == overflowIPKey {
			level = limiterLevels - 1
		}
		if ipRef, found := ipReferences.Load(key); found {
			return ipRef.(*IPReference)
		}
	}
	ipRef, loaded := ipReferences.LoadOrStore(key, &IPReference{windowStart: monotonicNow(), level: level})
	if !loaded {
		ipReferenceCounts[level].Add(1)
	}
	return ipRef.(*IPReference)
}

// cleanIPReferences forgets the IPs whose count has ended and that aren't blocked. Each is deleted and marked gone
// holding its mutex, so that no request counts in an entry out of the map.
func cleanIPReferences() {
	now := monotonicNow()
	countLasts := serverRequestLimits.countLasts()
	ipReferences.Range(func(ip, ipRef any) bool {
		ipData := ipRef.(*IPReference)
		ipData.mutex.Lock()
		if now-ipData.windowStart >= countLasts && ipData.blockedUntil <= now && ipReferences.CompareAndDelete(ip, ipRef) {
			ipData.gone = true
			ipReferenceCounts[ipData.level].Add(-1)
		}
		ipData.mutex.Unlock()
		return true
	})
}

// perIPRejected counts a request of the client and reports whether it must be rejected, with the seconds to wait
// (waitLocked): it is denied or blocked, or it goes over CII requests per CIS window, which blocks it for 5 seconds.
// With t elapsed since its count began, CII × (⌊t/CIS⌋ + 1) requests are allowed.
func perIPRejected(client clientAddress) (bool, int64) {
	nowUnix := time.Now().Unix()
	if until := deniedUntil(client); until > nowUnix { // Without the global lock, like the rest of the limiter
		return true, until - nowUnix
	}

	var ipData *IPReference
	for {
		ipData = limiterReference(client.key)
		ipData.mutex.Lock()
		if !ipData.gone { // Forgotten by cleanIPReferences meanwhile: a new one counts
			break
		}
		ipData.mutex.Unlock()
	}
	rejected, wait, newBlock := ipData.countLocked()
	level := ipData.level
	ipData.mutex.Unlock()
	if newBlock {
		// The client, or the network whose count it shares
		who := client.ip
		if level > 0 {
			if who = limiterNetworkKey(client.key, level); who == overflowIPKey {
				who = "*"
			}
		}
		serverWriteLogs(denialsLogName, nil, 0, who+" conn denial")
	}
	return rejected, (wait + int64(time.Second) - 1) / int64(time.Second)
}

// countLocked counts a request in the entry. wait is how long to wait if it is rejected, newBlock whether it started
// the block. Callers hold its mutex.
func (ipData *IPReference) countLocked() (rejected bool, wait int64, newBlock bool) {
	now := monotonicNow()
	if ipData.blockedUntil > now {
		return true, ipData.waitLocked(now), false
	}
	ipData.requestCount++

	windowLimit := serverRequestLimits.CIS.Load()
	maxRequests := serverRequestLimits.CII.Load()

	timeDiff := now - ipData.windowStart
	if timeDiff >= serverRequestLimits.countLasts() || timeDiff < 0 { // A new count (a test clock may go back)
		ipData.windowStart, timeDiff = now, 0
		ipData.requestCount = 1
	}
	if windowLimit == 0 || maxRequests == 0 {
		return false, 0, false
	}
	if ipData.requestCount > maxRequests*(timeDiff/windowLimit+1) {
		ipData.blockedUntil = now + 5*int64(time.Second)
		return true, ipData.waitLocked(now), true
	}
	return false, 0, false
}

// waitLocked is how long until a request of a blocked client gets through: when its block ends or, if later, when a
// window of CIS has room for one more (or the count ends). Callers hold its mutex.
func (ipData *IPReference) waitLocked(now int64) int64 {
	until := ipData.blockedUntil
	if window, maxRequests := serverRequestLimits.CIS.Load(), serverRequestLimits.CII.Load(); window > 0 && maxRequests > 0 {
		windows := ipData.requestCount / maxRequests // Once these are over, CII × (windows + 1) is more than the count
		until = max(until, ipData.windowStart+min(windows*window, serverRequestLimits.countLasts()))
	}
	return until - now
}

// IPReference is the limiter entry of an IP. Times are of the monotonic clock (monotonicNow).
type IPReference struct {
	mutex        sync.Mutex
	blockedUntil int64
	windowStart  int64
	requestCount int64
	level        int  // Its level (limiterLevels), fixed when it is made
	gone         bool // Deleted from ipReferences: whoever took it before looks it up again
}
