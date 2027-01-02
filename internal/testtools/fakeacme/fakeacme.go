// Package fakeacme is an ACME authority (RFC 8555, 8737 and 9773) for the tests. It validates the names for real, against
// the addresses it is given, and doesn't check signatures, which are of the library. What it refuses, and how it says it, is
// as in Boulder, the program of Let's Encrypt.
package fakeacme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Authority is the CA. Its fields are changed under Lock.
type Authority struct {
	sync.Mutex
	URL           string // Of its directory
	HTTPAddr      string // Where every name is, for HTTP-01 and TLS-ALPN-01
	TLSAddr       string
	Refused       map[string]bool                                     // Names that don't validate, whatever the server answers
	Rejected      map[string]bool                                     // Names that an order can't have
	Paused        map[string]bool                                     // Names that failed so many times that the account can't ask for them
	CAA           map[string]bool                                     // Names whose CAA record, looked at again when the order is finalized, forbids the certificate
	OnlyDNS       map[string]bool                                     // Names that can only be validated by DNS-01
	Processing    int                                                 // How many times an order says that its certificate is being made, and then the certificate that it isn't there yet
	Silent        map[string]bool                                     // Names whose validation never ends
	KeepsPending  bool                                                // A validation that failed leaves its authorization pending, as step-ca
	Unnamed       bool                                                // What Rejected refuses doesn't say which name it is, as step-ca
	Crowded       map[string]bool                                     // Domains that have all the certificates of the week
	Limited       bool                                                // Every order is rateLimited, as the account has too many
	NoAccounts    bool                                                // Every new account is rateLimited
	OnlyOnce      bool                                                // A validation isn't used again in another order
	RenewalsAsked int                                                 // To ARI
	Forgotten     bool                                                // No account exists any more, until one is registered
	Lifetime      time.Duration                                       // Of the certificates; 90 days
	Window        func(leaf *x509.Certificate) (start, end time.Time) // Of ARI; nil: as Let's Encrypt, a third of the life left

	Orders      []Order        // Every order asked for
	Validations map[string]int // By name and method: "a.example.com http-01"
	Issued      []*x509.Certificate
	Contact     string // The last e-mail of the account

	server         *httptest.Server
	key            *ecdsa.PrivateKey
	root           *x509.Certificate
	thumbprint     string
	accounts       int
	authorizations []*authorization
	orders         []*order
	replaced       map[string]bool
	chains         [][]byte
	pending        []int    // How many times each of chains still isn't there
	issuedTo       []string // The account of each one of Issued
}

// Order is what an order asked for.
type Order struct {
	Names    []string
	Replaces string
}

type authorization struct{ name, status, token, problem, method string }

type order struct {
	names          []string
	authorizations []int
	certificate    int
	status         string
	replaces       string
	account        string
	wait           int    // How many times it is still processing
	problem        string // Why it became invalid
}

// New starts a CA. Close ends it.
func New() *Authority {
	ca := &Authority{Lifetime: 90 * 24 * time.Hour, Validations: map[string]int{}, Refused: map[string]bool{}, Rejected: map[string]bool{}, Paused: map[string]bool{}, CAA: map[string]bool{}, Silent: map[string]bool{}, Crowded: map[string]bool{}, OnlyDNS: map[string]bool{}, replaced: map[string]bool{}}
	ca.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fake ACME"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte{1, 2, 3, 4}}
	der, _ := x509.CreateCertificate(rand.Reader, template, template, &ca.key.PublicKey, ca.key)
	ca.root, _ = x509.ParseCertificate(der)
	ca.server = httptest.NewServer(http.HandlerFunc(ca.answer))
	ca.URL = ca.server.URL + "/directory"
	return ca
}

// Close ends the CA.
func (ca *Authority) Close() { ca.server.Close() }

func (ca *Authority) answer(w http.ResponseWriter, r *http.Request) {
	ca.Lock()
	defer ca.Unlock()
	base := ca.server.URL
	w.Header().Set("Replay-Nonce", base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(time.Now().UnixNano(), 36))))
	reply := func(status int, value any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(value)
	}
	refuse := func(status int, kind string, detail string, parts ...map[string]any) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "urn:ietf:params:acme:error:" + kind, "detail": detail, "status": status, "subproblems": parts})
	}
	kind, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if kind == "directory" {
		reply(200, map[string]any{"newNonce": base + "/nonce", "newAccount": base + "/account", "newOrder": base + "/order", "revokeCert": base + "/revoke", "keyChange": base + "/key", "renewalInfo": base + "/ari",
			"meta": map[string]any{"termsOfService": base + "/terms"}})
		return
	}
	if kind == "nonce" {
		w.WriteHeader(200)
		return
	}
	if kind == "ari" {
		ca.RenewalsAsked++
		for _, leaf := range ca.Issued {
			if ariID(leaf) == rest {
				start, end := leaf.NotAfter.Add(-leaf.NotAfter.Sub(leaf.NotBefore)/3), leaf.NotAfter.Add(-leaf.NotAfter.Sub(leaf.NotBefore)/3+48*time.Hour)
				if ca.Window != nil {
					start, end = ca.Window(leaf)
				}
				w.Header().Set("Retry-After", "21600")
				reply(200, map[string]any{"suggestedWindow": map[string]any{"start": start, "end": end}})
				return
			}
		}
		refuse(404, "malformed", "no such certificate")
		return
	}
	var sealed struct{ Protected, Payload string }
	body, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(body, &sealed)
	head, _ := base64.RawURLEncoding.DecodeString(sealed.Protected)
	payload, _ := base64.RawURLEncoding.DecodeString(sealed.Payload)
	var protected struct {
		KID string
		JWK *struct{ Crv, Kty, X, Y string }
	}
	_ = json.Unmarshal(head, &protected)
	if kind == "account" {
		var sent struct{ Contact []string }
		if _ = json.Unmarshal(payload, &sent); len(sent.Contact) > 0 {
			ca.Contact = sent.Contact[0]
		}
		if protected.JWK != nil && ca.NoAccounts {
			refuse(429, "rateLimited", "too many accounts")
			return
		}
		if protected.JWK != nil {
			sum := sha256.Sum256([]byte(fmt.Sprintf(`{"crv":"%s","kty":"%s","x":"%s","y":"%s"}`, protected.JWK.Crv, protected.JWK.Kty, protected.JWK.X, protected.JWK.Y)))
			ca.thumbprint, ca.Forgotten = base64.RawURLEncoding.EncodeToString(sum[:]), false
			ca.accounts++
			w.Header().Set("Location", base+"/account/"+strconv.Itoa(ca.accounts))
			reply(201, map[string]any{"status": "valid"})
			return
		}
		reply(200, map[string]any{"status": "valid"})
		return
	}
	if ca.Forgotten {
		refuse(400, "accountDoesNotExist", "no such account")
		return
	}
	number, _ := strconv.Atoi(rest)
	switch kind {
	case "order":
		if rest != "" {
			ca.showOrder(w, reply, 200, number)
			return
		}
		var asked struct {
			Identifiers []struct{ Value string }
			Replaces    string
		}
		_ = json.Unmarshal(payload, &asked)
		placed := &order{status: "pending", replaces: asked.Replaces, certificate: -1}
		var parts []map[string]any
		var paused []string
		for _, identifier := range asked.Identifiers {
			placed.names = append(placed.names, identifier.Value)
			if ca.Paused[identifier.Value] {
				paused = append(paused, identifier.Value)
			}
			if ca.Rejected[identifier.Value] {
				parts = append(parts, map[string]any{"type": "urn:ietf:params:acme:error:rejectedIdentifier", "detail": "forbidden by policy", "identifier": map[string]any{"type": "dns", "value": identifier.Value}})
			}
		}
		ca.Orders = append(ca.Orders, Order{placed.names, asked.Replaces})
		crowded := slices.IndexFunc(placed.names, func(name string) bool {
			for domain := range ca.Crowded {
				if name == domain || strings.HasSuffix(name, "."+domain) {
					return true
				}
			}
			return false
		})
		switch {
		case len(paused) > 0: // Also in a renewal
			refuse(429, "rateLimited", "Your account is temporarily prevented from requesting certificates for "+strings.Join(paused, ", ")+" and possibly others. Please visit: "+base+"/unpause")
			return
		case ca.Limited:
			refuse(429, "rateLimited", "too many new orders (300) from this account in the last 3h0m0s, retry after 2027-01-01 00:00:00 UTC: see https://letsencrypt.org/docs/rate-limits/#new-orders-per-account")
			return
		case crowded >= 0:
			refuse(429, "rateLimited", fmt.Sprintf("too many certificates (50) already issued for %q in the last 168h0m0s, retry after 2027-01-01 00:00:00 UTC: see https://letsencrypt.org/docs/rate-limits/#new-certificates-per-registered-domain", placed.names[crowded]))
			return
		case ca.failedTooMuch(placed.names) != "":
			refuse(429, "rateLimited", "too many failed authorizations (5) for \""+ca.failedTooMuch(placed.names)+"\" in the last 1h0m0s")
			return
		case len(parts) > 0 && ca.Unnamed:
			refuse(400, "rejectedIdentifier", "The server will not issue certificates for the identifier")
			return
		case len(parts) == 1: // Alone, it has no subproblem
			refuse(400, "rejectedIdentifier", fmt.Sprintf("Error creating new order :: Cannot issue for %q: %s", parts[0]["identifier"].(map[string]any)["value"], parts[0]["detail"]))
			return
		case len(parts) > 0:
			refuse(400, "rejectedIdentifier", "some names can't be issued", parts...)
			return
		case asked.Replaces != "" && ca.replaced[asked.Replaces]:
			refuse(409, "alreadyReplaced", "already replaced")
			return
		}
		if at := slices.IndexFunc(ca.Issued, func(leaf *x509.Certificate) bool { return ariID(leaf) == asked.Replaces }); at >= 0 {
			if ca.issuedTo[at] != protected.KID {
				refuse(403, "unauthorized", "requester account did not request the certificate being replaced by this order")
				return
			}
			if !slices.ContainsFunc(placed.names, func(name string) bool { return slices.Contains(ca.Issued[at].DNSNames, name) }) {
				refuse(400, "malformed", "identifiers in this order do not match any identifiers in the certificate being replaced")
				return
			}
		}
		placed.account = protected.KID
		for _, name := range placed.names { // What is valid or pending is used again
			at := slices.IndexFunc(ca.authorizations, func(known *authorization) bool {
				return !ca.OnlyOnce && known.name == name && (known.status == "valid" || known.status == "pending")
			})
			if at < 0 {
				at = len(ca.authorizations)
				ca.authorizations = append(ca.authorizations, &authorization{name: name, status: "pending", token: "token-" + strconv.Itoa(at)})
			}
			placed.authorizations = append(placed.authorizations, at)
		}
		ca.orders = append(ca.orders, placed)
		ca.showOrder(w, reply, 201, len(ca.orders)-1)
	case "authorization":
		known := ca.authorizations[number]
		if strings.Contains(string(payload), "deactivated") {
			known.status = "deactivated"
		}
		challenge := func(method string) map[string]any {
			shown := map[string]any{"type": method, "url": base + "/" + method + "/" + rest, "token": known.token, "status": "pending"}
			if known.method == method {
				if shown["status"] = known.status; known.status == "pending" && known.problem == "" {
					shown["status"] = "processing"
				}
				if known.problem != "" {
					shown["error"] = map[string]any{"type": "urn:ietf:params:acme:error:unauthorized", "detail": known.problem, "status": 403}
				}
			}
			return shown
		}
		challenges := []any{challenge("dns-01"), challenge("tls-alpn-01"), challenge("http-01")}
		if ca.OnlyDNS[known.name] {
			challenges = challenges[:1]
		}
		reply(200, map[string]any{"status": known.status, "identifier": map[string]any{"type": "dns", "value": known.name}, "challenges": challenges})
	case "http-01", "tls-alpn-01":
		known := ca.authorizations[number]
		known.method = kind
		ca.Validations[known.name+" "+kind]++
		refused, answer := ca.Refused[known.name], known.token+"."+ca.thumbprint
		go func() { // Without the lock: the server under test answers meanwhile
			problem := ca.validate(kind, known.name, known.token, answer)
			if refused {
				problem = "refused by the test"
			}
			ca.Lock()
			defer ca.Unlock()
			if ca.Silent[known.name] {
				return
			}
			if known.problem = problem; problem == "" {
				known.status = "valid"
			} else if !ca.KeepsPending {
				known.status = "invalid"
			}
		}()
		reply(200, map[string]any{"type": kind, "url": base + "/" + kind + "/" + rest, "token": known.token, "status": "processing"})
	case "finalize":
		placed := ca.orders[number]
		if ca.orderStatus(placed) != "ready" {
			refuse(403, "orderNotReady", "not every name is valid")
			return
		}
		var asked struct{ CSR string }
		_ = json.Unmarshal(payload, &asked)
		der, _ := base64.RawURLEncoding.DecodeString(asked.CSR)
		request, err := x509.ParseCertificateRequest(der)
		if err != nil || !slices.Equal(slices.Sorted(slices.Values(request.DNSNames)), slices.Sorted(slices.Values(placed.names))) {
			refuse(400, "badCSR", "the names aren't those of the order")
			return
		}
		for _, name := range placed.names {
			if !ca.CAA[name] {
				continue
			}
			placed.problem = fmt.Sprintf("rechecking caa: While processing CAA for %s: CAA record for %s prevents issuance", name, name)
			if ca.Processing == 0 {
				refuse(403, "caa", "Error finalizing order :: "+placed.problem)
				return
			}
			break
		}
		if placed.wait = ca.Processing; placed.problem == "" {
			ca.issue(placed, request)
		}
		ca.showOrder(w, reply, 200, number)
	case "certificate":
		if ca.pending[number] > 0 {
			ca.pending[number]--
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(202)
			return
		}
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(ca.chains[number])
	default:
		refuse(404, "malformed", "nothing here")
	}
}

func (ca *Authority) orderStatus(placed *order) string {
	switch {
	case placed.wait > 0:
		placed.wait--
		return "processing"
	case placed.problem != "":
		return "invalid"
	}
	if placed.certificate >= 0 {
		return "valid"
	}
	status := "ready"
	for _, at := range placed.authorizations {
		switch ca.authorizations[at].status {
		case "valid":
		case "pending":
			if status == "ready" {
				status = "pending"
			}
		default:
			status = "invalid"
		}
	}
	return status
}

func (ca *Authority) showOrder(w http.ResponseWriter, reply func(int, any), code int, number int) {
	placed, base := ca.orders[number], ca.server.URL
	shown := map[string]any{"status": ca.orderStatus(placed), "finalize": base + "/finalize/" + strconv.Itoa(number)}
	var identifiers []any
	for _, name := range placed.names {
		identifiers = append(identifiers, map[string]any{"type": "dns", "value": name})
	}
	var authorizations []string
	for _, at := range placed.authorizations {
		authorizations = append(authorizations, base+"/authorization/"+strconv.Itoa(at))
	}
	shown["identifiers"], shown["authorizations"] = identifiers, authorizations
	if placed.problem != "" && shown["status"] == "invalid" {
		shown["error"] = map[string]any{"type": "urn:ietf:params:acme:error:caa", "detail": placed.problem, "status": 403}
	}
	if placed.certificate >= 0 && shown["status"] == "valid" {
		shown["certificate"] = base + "/certificate/" + strconv.Itoa(placed.certificate)
	}
	w.Header().Set("Location", base+"/order/"+strconv.Itoa(number))
	reply(code, shown)
}

func (ca *Authority) issue(placed *order, request *x509.CertificateRequest) {
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	now := time.Now()
	template := &x509.Certificate{SerialNumber: serial, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(ca.Lifetime), DNSNames: request.DNSNames, AuthorityKeyId: ca.root.SubjectKeyId, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.root, request.PublicKey, ca.key)
	if err != nil {
		panic(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	ca.Issued, ca.issuedTo = append(ca.Issued, leaf), append(ca.issuedTo, placed.account)
	placed.certificate = len(ca.chains)
	ca.pending = append(ca.pending, min(ca.Processing, 1))
	ca.chains = append(ca.chains, append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.root.Raw})...))
	if placed.replaces != "" {
		ca.replaced[placed.replaces] = true
	}
}

// failedTooMuch is the first name whose validations failed 5 times, or "".
func (ca *Authority) failedTooMuch(names []string) string {
	for _, name := range names {
		if ca.Refused[name] && ca.Validations[name+" http-01"]+ca.Validations[name+" tls-alpn-01"] >= 5 {
			return name
		}
	}
	return ""
}

// Statuses are those of the validations, by name: the last one of each.
func (ca *Authority) Statuses() map[string]string {
	ca.Lock()
	defer ca.Unlock()
	statuses := make(map[string]string)
	for _, known := range ca.authorizations {
		statuses[known.name] = known.status
	}
	return statuses
}

// Roots is the pool that trusts the CA.
func (ca *Authority) Roots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.root)
	return pool
}

func ariID(leaf *x509.Certificate) string {
	serial, _ := asn1.Marshal(leaf.SerialNumber)
	return base64.RawURLEncoding.EncodeToString(leaf.AuthorityKeyId) + "." + base64.RawURLEncoding.EncodeToString(serial[2:])
}

// validate asks the server for the answer of a challenge, as a CA does, and says why it isn't right, or "".
func (ca *Authority) validate(method string, name string, token string, answer string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if method == "http-01" {
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", ca.HTTPAddr)
		}}}
		request, _ := http.NewRequestWithContext(ctx, "GET", "http://"+name+"/.well-known/acme-challenge/"+token, nil)
		response, err := client.Do(request)
		if err != nil {
			return err.Error()
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(response.Body, 1024))
		if response.StatusCode != 200 || string(body) != answer {
			return fmt.Sprintf("%d %q", response.StatusCode, body)
		}
		return ""
	}
	if ca.TLSAddr == "" {
		return "connection refused"
	}
	connection, err := (&tls.Dialer{Config: &tls.Config{ServerName: name, NextProtos: []string{"acme-tls/1"}, InsecureSkipVerify: true}}).DialContext(ctx, "tcp", ca.TLSAddr) // #nosec G402 -- RFC 8737 looks at the certificate itself
	if err != nil {
		return err.Error()
	}
	defer connection.Close()
	state := connection.(*tls.Conn).ConnectionState()
	sum := sha256.Sum256([]byte(answer))
	expected, _ := asn1.Marshal(sum[:])
	for _, extension := range state.PeerCertificates[0].Extensions {
		if extension.Id.String() == "1.3.6.1.5.5.7.1.31" && string(extension.Value) == string(expected) && state.NegotiatedProtocol == "acme-tls/1" && slices.Equal(state.PeerCertificates[0].DNSNames, []string{name}) {
			return ""
		}
	}
	return "the certificate isn't that of the challenge"
}
