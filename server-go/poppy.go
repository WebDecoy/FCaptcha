package main

// Personal Agent Protocol (Poppy 1.0) verification, the same rules as
// WebDecoy's reference verifier. Every FCaptcha server replays
// test/fixtures/poppy-vectors.json, so a change here must keep all three
// (and the vectors) in step.
//
// A Poppy agent (Meta's Muse) sends a Poppy-Session JWT on each request,
// signed with a short-lived P-256 key that a delegation JWT (signed with one
// of the agent's published keys) authorizes. A verified session proves which
// agent sent the request and that it acts for a user; it never identifies the
// user. Spec: https://personalagentprotocol.org/docs/1.0/spec.
//
// Trust is curated (poppyCurated). The client_id a request names is never
// fetched. Not checked: aud (the business's issuer, unknowable here; htu and
// iat already bind the session to this URL and minute) and jti reuse
// (optional in the spec).

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Header names.
const (
	poppySessionHeader = "Poppy-Session"
	poppyVersionHeader = "Poppy-Version"
)

const (
	poppySessionTyp    = "poppy-session+jwt"
	poppyDelegationTyp = "poppy-delegation+jwt"

	// poppyMaxDelegationLifetime is the spec's cap on a delegation's exp - iat.
	poppyMaxDelegationLifetime = 24 * time.Hour
	// poppyIATMaxAge is how old a session's iat may be. The spec suggests an
	// acceptance window "such as one minute"; poppyClockSkew is added on top.
	poppyIATMaxAge = 60 * time.Second
	// poppyClockSkew tolerated in both directions.
	poppyClockSkew = 30 * time.Second

	poppyMaxHeaderBytes = 16 << 10
)

// PoppyStatus is the verdict for one request.
type PoppyStatus string

const (
	// PoppyStatusNone: the request carries no Poppy-Session header.
	PoppyStatusNone PoppyStatus = "none"
	// PoppyStatusVerified: a trusted agent's delegated key signed a session bound
	// to this request.
	PoppyStatusVerified PoppyStatus = "verified"
	// PoppyStatusInvalid: the session names a trusted agent and fails a check.
	// This is forgery evidence: only that agent can produce a valid one.
	PoppyStatusInvalid PoppyStatus = "invalid"
	// PoppyStatusUnknownKey: the session cannot be judged. It names an agent we do
	// not trust, a delegation key we do not hold (possibly a rotation we have
	// not fetched yet), or it does not parse far enough to name anyone.
	// Unproven is not forged, so callers must not treat this as impersonation.
	PoppyStatusUnknownKey PoppyStatus = "unknown_key"
)

// PoppyJWK is the public-key subset of RFC 7517 Poppy uses: EC P-256 and RSA.
type PoppyJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Kid string `json:"kid,omitempty"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
	// D is decoded only so that a cnf.jwk carrying private material can be
	// refused; it is never used.
	D string `json:"d,omitempty"`
}

// PoppyAgent is one trusted Poppy agent: its client_id (the agent metadata URL)
// and the keys currently published at its jwks_uri.
type PoppyAgent struct {
	ClientID string     `json:"client_id"`
	Name     string     `json:"name"`
	Category string     `json:"category"`
	Keys     []PoppyJWK `json:"keys"`
}

// Operator is the host of the agent's client_id, e.g. "muse.ai".
func (a PoppyAgent) Operator() string {
	u, err := url.Parse(a.ClientID)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// PoppyRequest is what the verifier needs from the live request.
type PoppyRequest struct {
	Method string
	// URL is the full URL the client requested, as seen at the origin the
	// agent addressed (scheme, host and path). Query and fragment are ignored.
	URL           string
	Session       string // Poppy-Session header value
	Authorization string // Authorization header value, if any
}

// PoppyResult is the verdict plus the identity it established.
type PoppyResult struct {
	Status PoppyStatus `json:"status"`
	// Set when the session names a trusted agent (verified or invalid).
	ClientID string `json:"client_id,omitempty"`
	Name     string `json:"name,omitempty"`
	Category string `json:"category,omitempty"`
	Operator string `json:"operator,omitempty"`
	// Delegated is true for every verified session: the agent is acting for a
	// user. It says nothing about who the user is.
	Delegated bool `json:"delegated,omitempty"`
	// DelegationKeyID is the kid of the agent key that signed the delegation.
	DelegationKeyID string `json:"delegation_kid,omitempty"`
	DelegationAlg   string `json:"delegation_alg,omitempty"`
	// Reason explains a non-verified verdict.
	Reason string `json:"reason,omitempty"`
}

// VerifyPoppy checks a request's Poppy-Session against the trusted agents.
func VerifyPoppy(req PoppyRequest, trusted []PoppyAgent, now time.Time) PoppyResult {
	session := strings.TrimSpace(req.Session)
	if session == "" {
		return PoppyResult{Status: PoppyStatusNone}
	}
	if len(session) > poppyMaxHeaderBytes {
		return PoppyResult{Status: PoppyStatusUnknownKey, Reason: "session header too large"}
	}

	sess, err := poppyParseJWT(session)
	if err != nil {
		return PoppyResult{Status: PoppyStatusUnknownKey, Reason: "session: " + err.Error()}
	}
	var sc poppySessionClaims
	if err := json.Unmarshal(sess.payload, &sc); err != nil || sc.Iss == "" {
		return PoppyResult{Status: PoppyStatusUnknownKey, Reason: "session: no iss"}
	}

	var agent *PoppyAgent
	for i := range trusted {
		if trusted[i].ClientID == sc.Iss {
			agent = &trusted[i]
			break
		}
	}
	if agent == nil {
		return PoppyResult{Status: PoppyStatusUnknownKey, Reason: "untrusted agent"}
	}

	res := PoppyResult{
		ClientID: agent.ClientID,
		Name:     agent.Name,
		Category: agent.Category,
		Operator: agent.Operator(),
	}
	invalid := func(format string, args ...any) PoppyResult {
		res.Status = PoppyStatusInvalid
		res.Reason = fmt.Sprintf(format, args...)
		return res
	}

	// ---- Session header ----
	var sh poppySessionJOSE
	if err := json.Unmarshal(sess.header, &sh); err != nil {
		return invalid("session header: %v", err)
	}
	if sh.Typ != poppySessionTyp {
		return invalid("session typ %q", sh.Typ)
	}
	if sh.Alg != "ES256" {
		return invalid("session alg %q", sh.Alg)
	}
	if sh.Dlg == "" {
		return invalid("session has no poppy_dlg")
	}

	// ---- Delegation ----
	dlg, err := poppyParseJWT(sh.Dlg)
	if err != nil {
		return invalid("delegation: %v", err)
	}
	var dh poppyDelegationJOSE
	if err := json.Unmarshal(dlg.header, &dh); err != nil {
		return invalid("delegation header: %v", err)
	}
	if dh.Typ != poppyDelegationTyp {
		return invalid("delegation typ %q", dh.Typ)
	}
	if dh.Alg != "ES256" && dh.Alg != "PS384" {
		return invalid("delegation alg %q", dh.Alg)
	}
	var signer *PoppyJWK
	for i := range agent.Keys {
		if agent.Keys[i].Kid == dh.Kid && dh.Kid != "" {
			signer = &agent.Keys[i]
			break
		}
	}
	if signer == nil {
		// A key we do not hold. Agents rotate; the caller's key cache may be
		// behind. Not judged, so not forged.
		return PoppyResult{Status: PoppyStatusUnknownKey, ClientID: res.ClientID, Name: res.Name,
			Category: res.Category, Operator: res.Operator, Reason: "unknown delegation kid"}
	}
	if signer.Alg != "" && signer.Alg != dh.Alg {
		return invalid("delegation alg %s does not match key alg %s", dh.Alg, signer.Alg)
	}
	if err := poppyVerifyJWS(dlg, dh.Alg, *signer); err != nil {
		return invalid("delegation signature: %v", err)
	}
	res.DelegationKeyID = dh.Kid
	res.DelegationAlg = dh.Alg

	var dc poppyDelegationClaims
	if err := json.Unmarshal(dlg.payload, &dc); err != nil {
		return invalid("delegation claims: %v", err)
	}
	if dc.Iss != sc.Iss {
		return invalid("delegation iss does not match session iss")
	}
	if dc.Iat == nil || dc.Exp == nil {
		return invalid("delegation missing iat or exp")
	}
	dIat, dExp := poppyUnix(*dc.Iat), poppyUnix(*dc.Exp)
	if !dExp.After(dIat) {
		return invalid("delegation exp is not after iat")
	}
	if dExp.Sub(dIat) > poppyMaxDelegationLifetime {
		return invalid("delegation lifetime %s exceeds 24h", dExp.Sub(dIat))
	}
	if now.After(dExp.Add(poppyClockSkew)) {
		return invalid("delegation expired")
	}
	if dIat.After(now.Add(poppyClockSkew)) {
		return invalid("delegation iat in the future")
	}
	if dc.Cnf == nil || dc.Cnf.JWK == nil {
		return invalid("delegation has no cnf.jwk")
	}
	cnf := *dc.Cnf.JWK
	if cnf.D != "" {
		return invalid("cnf.jwk contains private key material")
	}
	if cnf.Kty != "EC" || cnf.Crv != "P-256" {
		return invalid("cnf.jwk is not an EC P-256 key")
	}

	// ---- Session signature, by the delegated key ----
	tp, err := poppyThumbprint(cnf)
	if err != nil {
		return invalid("cnf.jwk: %v", err)
	}
	if sh.Kid != tp {
		return invalid("session kid is not the delegated key's thumbprint")
	}
	if err := poppyVerifyJWS(sess, "ES256", cnf); err != nil {
		return invalid("session signature: %v", err)
	}

	// ---- Session claims, bound to this request ----
	if sc.Sid == "" || sc.Sub == "" || sc.Jti == "" {
		return invalid("session missing sid, sub or jti")
	}
	if sc.Htm != req.Method {
		return invalid("htm %q does not match method %q", sc.Htm, req.Method)
	}
	want, err := poppyNormalizeHTU(req.URL)
	if err != nil {
		return invalid("request url: %v", err)
	}
	got, err := poppyNormalizeHTU(sc.Htu)
	if err != nil {
		return invalid("htu: %v", err)
	}
	if got != want {
		return invalid("htu %q does not match request %q", got, want)
	}
	if sc.Iat == nil {
		return invalid("session missing iat")
	}
	sIat := poppyUnix(*sc.Iat)
	if sIat.After(now.Add(poppyClockSkew)) {
		return invalid("session iat in the future")
	}
	if now.Sub(sIat) > poppyIATMaxAge+poppyClockSkew {
		return invalid("session iat too old")
	}
	if sIat.After(dExp.Add(poppyClockSkew)) {
		return invalid("session signed after its delegation expired")
	}

	// ath binds the access token. Absent token => ath must be absent. A
	// present Authorization with no ath may be the site's own credential, not
	// a Poppy access token, so it is not a failure on its own.
	token := poppyAccessToken(req.Authorization)
	if sc.Ath != "" {
		if token == "" {
			return invalid("ath present without an access token")
		}
		sum := sha256.Sum256([]byte(token))
		if sc.Ath != base64.RawURLEncoding.EncodeToString(sum[:]) {
			return invalid("ath does not match the access token")
		}
	}

	res.Status = PoppyStatusVerified
	res.Delegated = true
	return res
}

type poppySessionJOSE struct {
	Typ string `json:"typ"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Dlg string `json:"poppy_dlg"`
}

type poppySessionClaims struct {
	Iss string   `json:"iss"`
	Sub string   `json:"sub"`
	Sid string   `json:"sid"`
	Htm string   `json:"htm"`
	Htu string   `json:"htu"`
	Iat *float64 `json:"iat"`
	Jti string   `json:"jti"`
	Ath string   `json:"ath"`
}

type poppyDelegationJOSE struct {
	Typ string `json:"typ"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type poppyDelegationClaims struct {
	Iss string   `json:"iss"`
	Iat *float64 `json:"iat"`
	Exp *float64 `json:"exp"`
	Cnf *struct {
		JWK *PoppyJWK `json:"jwk"`
	} `json:"cnf"`
}

func poppyUnix(v float64) time.Time { return time.Unix(int64(v), 0) }

type poppyJWS struct {
	header, payload []byte
	signingInput    string
	sig             []byte
}

func poppyParseJWT(s string) (*poppyJWS, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a compact JWS")
	}
	h, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("bad header encoding")
	}
	p, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("bad payload encoding")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("bad signature encoding")
	}
	if !json.Valid(h) || !json.Valid(p) {
		return nil, errors.New("header or payload is not JSON")
	}
	return &poppyJWS{header: h, payload: p, signingInput: parts[0] + "." + parts[1], sig: sig}, nil
}

func poppyVerifyJWS(t *poppyJWS, alg string, key PoppyJWK) error {
	switch alg {
	case "ES256":
		pub, err := poppyECPublicKey(key)
		if err != nil {
			return err
		}
		if len(t.sig) != 64 {
			return errors.New("ES256 signature is not 64 bytes")
		}
		h := sha256.Sum256([]byte(t.signingInput))
		r := new(big.Int).SetBytes(t.sig[:32])
		s := new(big.Int).SetBytes(t.sig[32:])
		if !ecdsa.Verify(pub, h[:], r, s) {
			return errors.New("bad signature")
		}
		return nil
	case "PS384":
		pub, err := poppyRSAPublicKey(key)
		if err != nil {
			return err
		}
		h := sha512.Sum384([]byte(t.signingInput))
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA384}
		if err := rsa.VerifyPSS(pub, crypto.SHA384, h[:], t.sig, opts); err != nil {
			return errors.New("bad signature")
		}
		return nil
	}
	return fmt.Errorf("unsupported alg %q", alg)
}

func poppyECPublicKey(k PoppyJWK) (*ecdsa.PublicKey, error) {
	if k.Kty != "EC" || k.Crv != "P-256" {
		return nil, errors.New("not an EC P-256 key")
	}
	x, err1 := base64.RawURLEncoding.DecodeString(k.X)
	y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
	if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
		return nil, errors.New("bad EC coordinates")
	}
	// Uncompressed point; ecdh refuses one that is not on the curve.
	pt := append([]byte{4}, append(x, y...)...)
	if _, err := ecdh.P256().NewPublicKey(pt); err != nil {
		return nil, errors.New("EC point not on curve")
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, nil
}

func poppyRSAPublicKey(k PoppyJWK) (*rsa.PublicKey, error) {
	if k.Kty != "RSA" {
		return nil, errors.New("not an RSA key")
	}
	n, err1 := base64.RawURLEncoding.DecodeString(k.N)
	e, err2 := base64.RawURLEncoding.DecodeString(k.E)
	if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
		return nil, errors.New("bad RSA parameters")
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	if bits := pub.N.BitLen(); bits < 2048 || bits > 4096 {
		return nil, fmt.Errorf("RSA key is %d bits; 2048-4096 required", bits)
	}
	return pub, nil
}

// poppyThumbprint is the RFC 7638 SHA-256 PoppyJWK thumbprint, base64url.
func poppyThumbprint(k PoppyJWK) (string, error) {
	var canon string
	switch k.Kty {
	case "EC":
		if k.Crv == "" || k.X == "" || k.Y == "" {
			return "", errors.New("incomplete EC key")
		}
		canon = fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, k.Crv, k.X, k.Y)
	case "RSA":
		if k.N == "" || k.E == "" {
			return "", errors.New("incomplete RSA key")
		}
		canon = fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, k.E, k.N)
	default:
		return "", fmt.Errorf("unsupported kty %q", k.Kty)
	}
	sum := sha256.Sum256([]byte(canon))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// poppyNormalizeHTU reduces a URL to the form htu is compared in (RFC 9449 §4.3,
// RFC 3986 §6.2.2-6.2.3): lowercase scheme and host, no default port, empty
// path as "/", no query or fragment. Percent-encoding is compared as sent.
func poppyNormalizeHTU(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", fmt.Errorf("scheme %q", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", errors.New("no host")
	}
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host = host + ":" + port
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path, nil
}

// poppyAccessToken extracts the token from "Bearer x" or "DPoP x".
func poppyAccessToken(authz string) string {
	authz = strings.TrimSpace(authz)
	sp := strings.IndexByte(authz, ' ')
	if sp < 0 {
		return ""
	}
	scheme := strings.ToLower(authz[:sp])
	if scheme != "bearer" && scheme != "dpop" {
		return ""
	}
	return strings.TrimSpace(authz[sp+1:])
}

// PoppySource is one curated Poppy agent, identified by its client_id.
type PoppySource struct {
	ClientID string
	Name     string
	Category string // maps to org allow toggles: "ai_crawlers" | "search_engines" | "monitoring"
}

// poppyCurated is the one list of Poppy agents WebDecoy trusts. Ingest verifies
// against it, and the backend fetches it for the edge validator. A valid
// session proves only who holds the key, so adding an agent is a reviewed
// decision, exactly as for curatedSignedAgents (Web Bot Auth).
var poppyCurated = []PoppySource{
	// Meta's Muse: the only agent with a published Poppy client_id as of
	// 2026-12-08 (two ES256 keys). Also on the Web Bot Auth list as
	// https://muse.ai.
	{ClientID: "https://muse.ai/poppy/agent.json", Name: "Meta Muse", Category: "ai_crawlers"},
}

const poppyMaxDocBytes = 64 << 10

// fetchPoppyAgent resolves a curated source to its current keys: the agent
// metadata at client_id, then the JWKS at its jwks_uri. Redirects are refused
// (the spec fetches client_id without following them), client_id must echo
// the URL it was fetched from, and jwks_uri must be https on the same host.
//
// The client should refuse private addresses; fetchPoppyAgent refuses redirects
// itself whatever client it is given.
func fetchPoppyAgent(ctx context.Context, client *http.Client, src PoppySource) (PoppyAgent, error) {
	noRedirect := *client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	var meta struct {
		ClientID string `json:"client_id"`
		JWKSURI  string `json:"jwks_uri"`
	}
	if err := poppyGetJSON(ctx, &noRedirect, src.ClientID, &meta); err != nil {
		return PoppyAgent{}, fmt.Errorf("agent metadata: %w", err)
	}
	if meta.ClientID != src.ClientID {
		return PoppyAgent{}, fmt.Errorf("agent metadata client_id %q does not match %q", meta.ClientID, src.ClientID)
	}
	cu, err := url.Parse(src.ClientID)
	if err != nil {
		return PoppyAgent{}, err
	}
	ju, err := url.Parse(meta.JWKSURI)
	if err != nil || ju.Scheme != "https" || !strings.EqualFold(ju.Hostname(), cu.Hostname()) {
		return PoppyAgent{}, fmt.Errorf("jwks_uri %q is not https on %s", meta.JWKSURI, cu.Hostname())
	}

	var set struct {
		Keys []PoppyJWK `json:"keys"`
	}
	if err := poppyGetJSON(ctx, &noRedirect, meta.JWKSURI, &set); err != nil {
		return PoppyAgent{}, fmt.Errorf("jwks: %w", err)
	}
	agent := PoppyAgent{ClientID: src.ClientID, Name: src.Name, Category: src.Category}
	for _, k := range set.Keys {
		if k.Kid == "" || k.D != "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		switch {
		case k.Kty == "EC" && k.Crv == "P-256" && (k.Alg == "" || k.Alg == "ES256"):
			if _, err := poppyECPublicKey(k); err != nil {
				continue
			}
		case k.Kty == "RSA" && (k.Alg == "" || k.Alg == "PS384"):
			if _, err := poppyRSAPublicKey(k); err != nil {
				continue
			}
		default:
			continue
		}
		agent.Keys = append(agent.Keys, PoppyJWK{Kty: k.Kty, Crv: k.Crv, X: k.X, Y: k.Y, N: k.N, E: k.E, Kid: k.Kid, Alg: k.Alg})
	}
	if len(agent.Keys) == 0 {
		return PoppyAgent{}, errors.New("jwks has no usable ES256 or PS384 keys")
	}
	return agent, nil
}

func poppyGetJSON(ctx context.Context, client *http.Client, u string, into any) error {
	if !strings.HasPrefix(u, "https://") {
		return fmt.Errorf("%q is not https", u)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, poppyMaxDocBytes+1))
	if err != nil {
		return err
	}
	if len(body) > poppyMaxDocBytes {
		return fmt.Errorf("%s: larger than %d bytes", u, poppyMaxDocBytes)
	}
	return json.Unmarshal(body, into)
}
