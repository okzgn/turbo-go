package autocert

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
)

// Issuer asks a CA for certificates. It is used by one goroutine.
type Issuer struct {
	Client     *acme.Client
	Account    acme.Account // Registered (Register)
	Challenges *Challenges
	TLSReady   func() bool // Whether port 443 answers: without it, TLS-ALPN-01 isn't tried
}

// Issued is a new certificate.
type Issued struct {
	PEM   []byte // Its key and its chain
	TLS   *tls.Certificate
	Leaf  *x509.Certificate
	Renew *acme.RenewalInfo // Of ARI, or nil
}

// NewClient is the client of the CA at directory.
func NewClient(directory string, userAgent string) *acme.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = 30 * time.Second
	return &acme.Client{
		Directory: directory, UserAgent: userAgent, PollInterval: 2 * time.Second, PollTimeout: 2 * time.Minute,
		HTTPClient: &http.Client{Transport: transport, Timeout: time.Minute},
	}
}

// NewAccount registers a new account, with a new key, which it also gives in PEM. Who calls it accepted the terms of the
// CA.
func NewAccount(ctx context.Context, client *acme.Client, email string) (acme.Account, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return acme.Account{}, nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return acme.Account{}, nil, err
	}
	account := acme.Account{PrivateKey: key, TermsOfServiceAgreed: true}
	if email != "" {
		account.Contact = []string{"mailto:" + email}
	}
	if account, err = client.NewAccount(ctx, account); err != nil {
		return acme.Account{}, nil, err
	}
	return account, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

// abandonWait is how long is left to tell the CA that an order is abandoned, also when Turbo stops.
const abandonWait = 2 * time.Second

// Obtain asks for a certificate of order.Names. The names that the CA can't validate are left out, and come in failed
// with why: with the others there is a certificate. Without any other that order.Have doesn't have, issued is nil. err is
// for what isn't the fault of a name.
func (issuer *Issuer) Obtain(ctx context.Context, order Order) (issued *Issued, failed map[string]string, err error) {
	failed = make(map[string]string)
	names := slices.Clone(order.Names)
	replaces := ""
	if order.Replaces != nil && order.Replaces.CA == issuer.Client.Directory && slices.ContainsFunc(names, func(name string) bool { return slices.Contains(order.Replaces.Leaf.DNSNames, name) }) {
		replaces, _ = acme.ARIUniqueIdentifier(order.Replaces.Leaf)
	}
	tried := make(map[string][]string) // The methods that failed for each name
	reasons := make(map[string]string)
	drop := func(name string, reason string) {
		failed[name] = reason
		names = slices.DeleteFunc(names, func(other string) bool { return other == name })
	}
	dropRefused := func(problem acme.Problem) bool {
		refused := refusedNames(problem, names)
		for _, name := range refused {
			drop(name.Value, name.Type)
		}
		return len(refused) > 0
	}
	for validated := 0; validated < 4; { // Each method once, the last order, and one more. Each refusal leaves less to ask for
		if !order.Needs(names) {
			return nil, failed, nil
		}
		request := acme.Order{Replaces: replaces}
		for _, name := range names {
			request.Identifiers = append(request.Identifiers, acme.Identifier{Type: "dns", Value: name})
		}
		placed, err := issuer.Client.NewOrder(ctx, issuer.Account, request)
		if problem := problemOf(err); err != nil {
			refused := dropRefused(problem)
			if !refused && problem.Type == acme.ProblemTypeRejectedIdentifier { // It doesn't say which: each one is asked for alone
				for _, name := range slices.Clone(names) {
					_, err := issuer.Client.NewOrder(ctx, issuer.Account, acme.Order{Identifiers: []acme.Identifier{{Type: "dns", Value: name}}})
					if alone := problemOf(err); alone.Type == acme.ProblemTypeRejectedIdentifier {
						drop(name, alone.Detail)
						refused = true
					}
				}
			}
			if !refused && replaces != "" && problem.Type != "" && problem.Type != acme.ProblemTypeRateLimited && !AccountGone(err) {
				// It may have been replaced already, or be of another account: without it, it is an order like any other
				replaces, refused = "", true
			}
			if refused {
				continue
			}
			return nil, failed, Step("asking for the certificate", err)
		}
		validated++
		invalid, err := issuer.validate(ctx, placed, tried)
		if err != nil {
			return nil, failed, err
		}
		if len(invalid) == 0 {
			issued, err := issuer.finalize(ctx, placed, names)
			if dropRefused(problemOf(err)) { // The CA looks again at the CAA records of what it validated a while ago
				continue
			}
			return issued, failed, err
		}
		for name, reason := range invalid {
			if reasons[name] != "" {
				reason = reasons[name] + " / " + reason
			}
			if reasons[name] = reason; issuer.method(tried[name], nil) == "" {
				drop(name, reason)
			}
		}
	}
	return nil, failed, errors.New("the CA didn't validate the names after several orders")
}

// methods are those of the validation, in the order they are tried.
var methods = []string{acme.ChallengeTypeHTTP01, acme.ChallengeTypeTLSALPN01}

// method is the next one for a name, or "": not tried, offered by the CA (nil: whichever) and possible here.
func (issuer *Issuer) method(tried []string, offered []acme.Challenge) string {
	for _, method := range methods {
		if slices.Contains(tried, method) || method == acme.ChallengeTypeTLSALPN01 && !issuer.TLSReady() {
			continue
		}
		if offered == nil || slices.ContainsFunc(offered, func(challenge acme.Challenge) bool { return challenge.Type == method }) {
			return method
		}
	}
	return ""
}

// validate has the CA validate every name of an order, and waits for all of them: one that fails doesn't stop the
// others, whose validations the next order uses, if the CA lets it. invalid are those that failed, and why, and tried
// notes how.
func (issuer *Issuer) validate(ctx context.Context, order acme.Order, tried map[string][]string) (invalid map[string]string, err error) {
	invalid = make(map[string]string)
	using := make(map[string]string) // The method of each name
	var started []acme.Authorization
	defer func() {
		if err == nil {
			return
		}
		// The CA counts what is left pending
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), abandonWait)
		defer cancel()
		for _, authorization := range started {
			_, _ = issuer.Client.DeactivateAuthorization(ctx, issuer.Account, authorization.Location)
		}
	}()
	for _, location := range order.Authorizations {
		authorization, err := issuer.Client.GetAuthorization(ctx, issuer.Account, location)
		if err != nil {
			return nil, Step("reading an authorization", err)
		}
		name := authorization.Identifier.Value
		if authorization.Status == acme.StatusValid {
			continue
		}
		method := issuer.method(tried[name], authorization.Challenges)
		if method == "" {
			tried[name] = methods
			invalid[name] = "the CA offers no validation that Turbo can answer"
			continue
		}
		using[name] = method
		at := slices.IndexFunc(authorization.Challenges, func(challenge acme.Challenge) bool { return challenge.Type == method })
		remove, err := issuer.Challenges.present(authorization.Challenges[at])
		if err != nil {
			return nil, Step("preparing a validation", err)
		}
		defer remove()
		started = append(started, authorization)
		if _, err := issuer.Client.InitiateChallenge(ctx, issuer.Account, authorization.Challenges[at]); err != nil {
			return nil, Step("starting a validation", err)
		}
	}
	deadline := time.Now().Add(issuer.Client.PollTimeout) // Of all of them, which were started together
	for len(started) > 0 {
		name := started[0].Identifier.Value
		authorization, err := issuer.Client.GetAuthorization(ctx, issuer.Account, started[0].Location)
		if err != nil {
			return nil, Step("waiting for the validation of "+name, err)
		}
		decided, problem := verdict(authorization, using[name])
		if !decided && time.Now().Before(deadline) {
			select {
			case <-time.After(issuer.Client.PollInterval):
				continue
			case <-ctx.Done():
				return nil, Step("waiting for the validation of "+name, ctx.Err())
			}
		}
		if !decided {
			problem = "the CA didn't decide in time"
		}
		if problem != "" {
			invalid[name] = using[name] + ": " + problem
			tried[name] = append(slices.Clone(tried[name]), using[name])
			if authorization.Status == acme.StatusPending { // The next order needs another one
				_, _ = issuer.Client.DeactivateAuthorization(ctx, issuer.Account, started[0].Location)
			}
		}
		started = started[1:]
	}
	return invalid, nil
}

// verdict reports whether the validation by a method ended and, if it failed, why. Some CAs, as step-ca, leave pending the
// authorization of a challenge that failed: RFC 8555 has those that they try again by themselves in processing.
func verdict(authorization acme.Authorization, method string) (decided bool, problem string) {
	if authorization.Status == acme.StatusValid {
		return true, ""
	}
	for _, challenge := range authorization.Challenges {
		if challenge.Type == method && challenge.Error != nil && challenge.Status != acme.StatusProcessing {
			return true, cmp.Or(challenge.Error.Detail, challenge.Error.Type, "it failed")
		}
	}
	return authorization.Status != acme.StatusPending && authorization.Status != acme.StatusProcessing, "the authorization is " + authorization.Status
}

// finalize gets the certificate of an order whose names are all valid.
func (issuer *Issuer) finalize(ctx context.Context, order acme.Order, names []string) (*Issued, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	request, err := acmez.NewCSR(key, names)
	if err != nil {
		return nil, err
	}
	if order, err = issuer.Client.FinalizeOrder(ctx, issuer.Account, order, request.Raw); err != nil {
		return nil, Step("finalizing the order", err)
	}
	var chains []acme.Certificate
	for {
		chains, err = issuer.Client.GetCertificateChain(ctx, issuer.Account, order.Certificate)
		var pending *acme.CertificatePendingError
		if !errors.As(err, &pending) {
			break
		}
		select {
		case <-time.After(max(time.Until(pending.RetryAfter), time.Second)):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err != nil {
		return nil, Step("downloading the certificate", err)
	}
	if len(chains) == 0 {
		return nil, errors.New("the CA gave no certificate")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	content := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), bytes.TrimSpace(chains[0].ChainPEM)...)
	issued, err := Parse(append(content, '\n'))
	if err != nil {
		return nil, Step("the CA gave a certificate that can't be used", err)
	}
	if ari := chains[0].RenewalInfo; ari != nil && ari.HasWindow() {
		issued.Renew = ari
	}
	return issued, nil
}

// Parse reads the key and the chain of a certificate of the store.
func Parse(content []byte) (*Issued, error) {
	pair, err := tls.X509KeyPair(content, content)
	if err != nil {
		return nil, err
	}
	if pair.Leaf == nil {
		if pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
			return nil, err
		}
	}
	return &Issued{PEM: content, TLS: &pair, Leaf: pair.Leaf}, nil
}

// stepError is an error of something that was being done. If the CA gave it, it says what the CA explained, without the
// address and the codes of the library.
type stepError struct {
	step string
	err  error
}

// Step is err, which happened while doing step.
func Step(step string, err error) error { return &stepError{step, err} }

func (failure *stepError) Unwrap() error { return failure.err }

func (failure *stepError) Error() string {
	if problem := problemOf(failure.err); problem.Detail != "" {
		return failure.step + ": " + problem.Detail
	}
	return failure.step + ": " + failure.err.Error()
}

// problemOf is what the CA answered, or an empty one: err isn't of the CA.
func problemOf(err error) acme.Problem {
	var problem acme.Problem
	var ofOrder *acme.Problem // That of an order that ended badly
	if errors.As(err, &ofOrder) && ofOrder != nil {
		return *ofOrder
	}
	errors.As(err, &problem)
	return problem
}

// RateLimited reports whether the CA refuses whatever it is asked for now: not a limit of the domain alone, which Let's
// Encrypt says in the text.
func RateLimited(err error) bool {
	problem := problemOf(err)
	return problem.Type == acme.ProblemTypeRateLimited && !strings.Contains(problem.Detail, "too many certificates")
}

// AccountGone reports whether the CA doesn't know the account any more.
func AccountGone(err error) bool { return problemOf(err).Type == acme.ProblemTypeAccountDoesNotExist }

// refusedNames are the names of an order that the CA refuses, each with why in Type.
func refusedNames(problem acme.Problem, names []string) (refused []acme.Identifier) {
	// Of the limits, only those of the failed validations are of a name: the last hour's, and the pause after too many in
	// a row. Let's Encrypt says it in the text
	if problem.Type == acme.ProblemTypeRateLimited && !strings.Contains(problem.Detail, "failed authorizations") && !strings.Contains(problem.Detail, "prevented from requesting certificates for") {
		return nil
	}
	for _, part := range problem.Subproblems {
		if slices.Contains(names, part.Identifier.Value) {
			refused = append(refused, acme.Identifier{Value: part.Identifier.Value, Type: part.Detail})
		}
	}
	if len(refused) == 0 && slices.Contains([]string{acme.ProblemTypeRejectedIdentifier, acme.ProblemTypeRateLimited, acme.ProblemTypeCAA}, problem.Type) { // Only in the text
		said := strings.FieldsFunc(problem.Detail, func(char rune) bool { return strings.ContainsRune(" ,:\"'", char) })
		for _, name := range names {
			if len(names) == 1 || slices.Contains(said, name) {
				refused = append(refused, acme.Identifier{Value: name, Type: problem.Detail})
			}
		}
	}
	return refused
}
