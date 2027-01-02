package autocert

import (
	"crypto/tls"
	"sync"
	"sync/atomic"

	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
)

// TLSProtocol is the ALPN protocol of TLS-ALPN-01 (RFC 8737).
const TLSProtocol = acmez.ACMETLS1Protocol

// Challenges are the answers of the validations in progress. The servers read them in every request and handshake: with
// none, they only look at active.
type Challenges struct {
	active atomic.Int32
	mutex  sync.RWMutex
	http   map[string]string           // Host and token -> key authorization
	tls    map[string]*tls.Certificate // Host -> certificate
}

// HTTP is the answer to GET /.well-known/acme-challenge/<token> on host, in lower case and without its port.
func (challenges *Challenges) HTTP(host string, token string) (string, bool) {
	if challenges.active.Load() == 0 {
		return "", false
	}
	challenges.mutex.RLock()
	defer challenges.mutex.RUnlock()
	answer, found := challenges.http[host+"/"+token]
	return answer, found
}

// TLS is the certificate of the handshake of a validation by TLS-ALPN-01, or nil.
func (challenges *Challenges) TLS(host string) *tls.Certificate {
	if challenges.active.Load() == 0 {
		return nil
	}
	challenges.mutex.RLock()
	defer challenges.mutex.RUnlock()
	return challenges.tls[host]
}

// present keeps the answer of a challenge until remove is called.
func (challenges *Challenges) present(challenge acme.Challenge) (remove func(), err error) {
	host := challenge.Identifier.Value
	var certificate *tls.Certificate
	if challenge.Type == acme.ChallengeTypeTLSALPN01 {
		if certificate, err = acmez.TLSALPN01ChallengeCert(challenge); err != nil {
			return nil, err
		}
	}
	challenges.mutex.Lock()
	defer challenges.mutex.Unlock()
	if challenges.http == nil {
		challenges.http, challenges.tls = make(map[string]string), make(map[string]*tls.Certificate)
	}
	if certificate != nil {
		challenges.tls[host] = certificate
	} else {
		challenges.http[host+"/"+challenge.Token] = challenge.KeyAuthorization
	}
	challenges.active.Add(1)
	return func() {
		challenges.mutex.Lock()
		defer challenges.mutex.Unlock()
		if certificate != nil {
			delete(challenges.tls, host)
		} else {
			delete(challenges.http, host+"/"+challenge.Token)
		}
		challenges.active.Add(-1)
	}, nil
}
