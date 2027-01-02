package autocert

import (
	"crypto/tls"
	"crypto/x509"
	"slices"
	"strconv"
	"time"
)

// MaxNames is how many names a certificate may have: the limit of Let's Encrypt's default profile.
const MaxNames = 100

// reissueWait is how long a certificate just issued isn't renewed, or a quarter of its life, whatever the dates say: with
// a wrong clock, each pass would issue another one.
const reissueWait = 24 * time.Hour

// Certificate is one of the store, a file each.
type Certificate struct {
	ID          string    `json:"-"`
	Group       string    `json:"group"`
	Shard       int       `json:"shard"` // Which one of its group, if it has more than MaxNames names
	CA          string    `json:"ca"`
	PEM         string    `json:"pem"` // Its key and its chain
	Issued      time.Time `json:"issued"`
	RenewAt     time.Time `json:"renewAt"`
	WindowStart time.Time `json:"windowStart,omitzero"` // Of ARI: RenewAt stays while it doesn't change
	WindowEnd   time.Time `json:"windowEnd,omitzero"`
	CheckAt     time.Time `json:"checkAt,omitzero"` // When ARI is asked again

	TLS  *tls.Certificate  `json:"-"`
	Leaf *x509.Certificate `json:"-"`
}

// Due reports whether it is time to renew it.
func (certificate *Certificate) Due(now time.Time, expiresSoon func(*x509.Certificate, time.Time) bool) bool {
	wait := min(reissueWait, certificate.Leaf.NotAfter.Sub(certificate.Leaf.NotBefore)/4)
	if now.Before(certificate.Issued.Add(wait)) && !now.Before(certificate.Issued) {
		return false
	}
	return !now.Before(certificate.RenewAt) || expiresSoon(certificate.Leaf, now)
}

// Failure is why a name, or a whole certificate, failed, and when it is tried again.
type Failure struct {
	Count  int       `json:"count"`
	At     time.Time `json:"at"`
	Next   time.Time `json:"next"`
	Reason string    `json:"reason"`
}

// State is what the store keeps of the failures. Without it, everything is simply tried again.
type State struct {
	Names       map[string]Failure `json:"names"`
	Shards      map[string]Failure `json:"shards"` // By ShardKey: what failed wasn't a name
	PausedUntil time.Time          `json:"pausedUntil,omitzero"`
}

// retryWaits is how long each failure in a row waits. The first two can't reach the 5 failures an hour of Let's Encrypt,
// with 2 in each pass.
var retryWaits = []time.Duration{15 * time.Minute, time.Hour, 3 * time.Hour, 6 * time.Hour, 12 * time.Hour, 24 * time.Hour}

// NextFailure is the failure after previous. What has a certificate waits less the closer the day that it expires is
// (expiry, or zero), before and after.
func NextFailure(previous Failure, now time.Time, reason string, expiry time.Time) Failure {
	wait := retryWaits[min(previous.Count, len(retryWaits)-1)]
	if !expiry.IsZero() {
		wait = min(wait, max(expiry.Sub(now).Abs()/4, time.Hour))
	}
	return Failure{Count: previous.Count + 1, At: now, Next: now.Add(wait), Reason: reason}
}

// LimitWait is how long nothing new is asked for once the CA refuses more requests.
const LimitWait = time.Hour

// waiting reports whether it isn't time yet to try again. One from the future was noted with a wrong clock.
func (failure Failure) waiting(now time.Time) bool {
	return now.Before(failure.Next) && !now.Before(failure.At)
}

// Paused reports whether the CA refused more requests a while ago.
func (state State) Paused(now time.Time) bool {
	return now.Before(state.PausedUntil) && !now.Add(LimitWait).Before(state.PausedUntil)
}

// ShardKey is the key of a certificate of a group in State.Shards.
func ShardKey(group string, shard int) string { return group + "/" + strconv.Itoa(shard) }

// Order is a certificate to ask for.
type Order struct {
	Group    string
	Shard    int
	Names    []string     // Sorted
	Replaces *Certificate // The one in use, or nil
	Have     []string     // The names that Replaces has for now: with only these left, no certificate is needed
}

// Needs reports whether a certificate for names, which are some of the order's, has anything that Replaces doesn't have.
func (order Order) Needs(names []string) bool {
	return slices.ContainsFunc(names, func(name string) bool { return !slices.Contains(order.Have, name) })
}

// Plan says which certificates to ask for, the most urgent first. wanted are the names of each group. It changes nothing.
func Plan(wanted map[string][]string, certificates []*Certificate, state State, now time.Time, expiresSoon func(*x509.Certificate, time.Time) bool) (orders []Order) {
	latestOf := make(map[string]map[int]*Certificate) // The last one of each shard, by group
	for _, certificate := range certificates {
		shards := latestOf[certificate.Group]
		if shards == nil {
			shards = make(map[int]*Certificate)
			latestOf[certificate.Group] = shards
		}
		if last := shards[certificate.Shard]; last == nil || certificate.Issued.After(last.Issued) {
			shards[certificate.Shard] = certificate
		}
	}
	groups := make([]string, 0, len(wanted))
	for group := range wanted {
		groups = append(groups, group)
	}
	slices.Sort(groups)
	for _, group := range groups {
		latest := latestOf[group]
		shards := make([]int, 0, len(latest))
		for shard := range latest {
			shards = append(shards, shard)
		}
		slices.Sort(shards)
		names := slices.Compact(slices.Sorted(slices.Values(wanted[group])))
		assigned := make(map[int][]string)
		var fresh []string
		for _, name := range names { // Each one stays where it is
			at := slices.IndexFunc(shards, func(shard int) bool { return slices.Contains(latest[shard].Leaf.DNSNames, name) })
			if at < 0 {
				fresh = append(fresh, name)
				continue
			}
			assigned[shards[at]] = append(assigned[shards[at]], name)
		}
		for _, name := range fresh {
			shard := 0
			for len(assigned[shard]) >= MaxNames {
				shard++
			}
			assigned[shard] = append(assigned[shard], name)
		}
		shards = shards[:0]
		for shard := range assigned {
			shards = append(shards, shard)
		}
		slices.Sort(shards)
		for _, shard := range shards {
			if state.Shards[ShardKey(group, shard)].waiting(now) {
				continue
			}
			current := latest[shard]
			var ready []string
			missing := false
			for _, name := range assigned[shard] {
				if state.Names[name].waiting(now) {
					continue
				}
				ready = append(ready, name)
				missing = missing || current == nil || !slices.Contains(current.Leaf.DNSNames, name)
			}
			due := current != nil && current.Due(now, expiresSoon)
			if len(ready) == 0 || !missing && !due {
				continue
			}
			if state.Paused(now) && !due { // The renewals have no limit
				continue
			}
			slices.Sort(ready)
			order := Order{Group: group, Shard: shard, Names: ready, Replaces: current}
			if current != nil && !due {
				order.Have = current.Leaf.DNSNames
			}
			orders = append(orders, order)
		}
	}
	slices.SortStableFunc(orders, func(a, b Order) int { return a.expires().Compare(b.expires()) })

	return orders
}

// expires is when the order stops being in time: what has no certificate goes after what is about to lose it.
func (order Order) expires() time.Time {
	if order.Replaces != nil && order.Have == nil {
		return order.Replaces.Leaf.NotAfter
	}
	return time.Unix(1<<40, 0)
}
