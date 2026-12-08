package main

import (
	"context"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Personal Agent Protocol detections, merged with Web Bot Auth's. Mirrors
// poppyDetections in server-node/poppy.js and server-python/poppy.py; the
// verdict-to-detection contract is test/fixtures/poppy-outcomes.json.

const (
	poppyKeyRefresh = 6 * time.Hour
	poppyKeyRetry   = 5 * time.Minute
	poppyKeyFetch   = 5 * time.Second
)

// poppyKeyring holds the curated agents' keys. It never blocks a request on
// the network: the first Poppy request starts a background fetch and is
// reported unverified; later requests verify from memory.
type poppyKeyring struct {
	sources []PoppySource
	client  *http.Client
	now     func() time.Time

	mu        sync.Mutex
	agents    []PoppyAgent
	fetchedAt time.Time
	attempted time.Time
	inflight  bool
	wg        sync.WaitGroup
}

func newPoppyKeyring(sources []PoppySource, client *http.Client) *poppyKeyring {
	if client == nil {
		client = newBoundedBotAuth().client // public addresses only, no redirects, size-capped
	}
	return &poppyKeyring{sources: sources, client: client, now: time.Now}
}

var poppyKeys = newPoppyKeyring(poppyCurated, nil)

func (k *poppyKeyring) trusted(force bool) []PoppyAgent {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	due := force || k.fetchedAt.IsZero() || now.Sub(k.fetchedAt) > poppyKeyRefresh
	if due && !k.inflight && (k.attempted.IsZero() || now.Sub(k.attempted) > poppyKeyRetry) {
		k.inflight, k.attempted = true, now
		k.wg.Add(1)
		go k.refresh()
	}
	return k.agents
}

func (k *poppyKeyring) refresh() {
	defer k.wg.Done()
	var fresh []PoppyAgent
	failed := false
	for _, src := range k.sources {
		ctx, cancel := context.WithTimeout(context.Background(), poppyKeyFetch)
		a, err := fetchPoppyAgent(ctx, k.client, src)
		cancel()
		if err != nil {
			failed = true
			log.Printf("[poppy] fetch %s: %v", src.ClientID, err)
			continue
		}
		fresh = append(fresh, a)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.inflight = false
	for _, old := range k.agents { // last-known-good for a source that failed
		kept := false
		for _, a := range fresh {
			kept = kept || a.ClientID == old.ClientID
		}
		if !kept {
			fresh = append(fresh, old)
		}
	}
	if len(fresh) > 0 {
		k.agents = fresh
	}
	if !failed {
		k.fetchedAt = k.now()
	}
}

// poppyDetections verifies the request's Poppy-Session, if any.
func poppyDetections(k *poppyKeyring, r *http.Request) []DetectionResult {
	session := r.Header.Get(poppySessionHeader)
	if session == "" {
		return nil
	}
	scheme := "https"
	if xfp := r.Header.Get("X-Forwarded-Proto"); xfp != "" {
		scheme = strings.ToLower(strings.TrimSpace(strings.Split(xfp, ",")[0]))
	} else if r.TLS == nil {
		scheme = "http"
	}
	res := VerifyPoppy(PoppyRequest{
		Method:        r.Method,
		URL:           scheme + "://" + r.Host + r.URL.EscapedPath(),
		Session:       session,
		Authorization: r.Header.Get("Authorization"),
	}, k.trusted(false), k.now())
	if res.Status == PoppyStatusUnknownKey && res.ClientID != "" {
		k.trusted(true) // a trusted agent's kid we do not hold: maybe a rotation
	}
	return classifyPoppy(res)
}

// classifyPoppy maps a verdict to detections, like classifyWebBotAuth: a
// verified session is a trustworthy declared agent, a forged one a
// contributory bot signal, and one we could not judge only an identification.
func classifyPoppy(res PoppyResult) []DetectionResult {
	switch res.Status {
	case PoppyStatusVerified:
		return []DetectionResult{{
			Category:   CategoryDeclaredAI,
			Score:      0.5,
			Confidence: 0.99,
			Reason:     "Verified AI agent (Personal Agent Protocol): " + res.Operator + ", acting for a user",
			Details: map[string]interface{}{
				"protocol": "poppy", "verified": true, "delegated": true,
				"operator": res.Operator, "clientId": res.ClientID, "keyId": res.DelegationKeyID,
			},
		}}
	case PoppyStatusInvalid:
		return []DetectionResult{{
			Category:   CategoryBot,
			Score:      0.5,
			Confidence: 0.5,
			Reason:     "Forged Personal Agent Protocol session (verification failed): " + res.Operator,
			Details: map[string]interface{}{
				"protocol": "poppy", "verified": false,
				"operator": res.Operator, "clientId": res.ClientID, "error": res.Reason,
			},
		}}
	case PoppyStatusUnknownKey:
		return []DetectionResult{{
			Category:   CategoryDeclaredAI,
			Score:      0.4,
			Confidence: 0.95,
			Reason:     "Personal agent request (Personal Agent Protocol, unverified)",
			Details:    map[string]interface{}{"protocol": "poppy", "verified": false},
		}}
	}
	return nil
}

// mergeAgentDetections combines Web Bot Auth and Poppy detections. A valid
// signature under either protocol can only come from the operator, so when
// one verified, the other's failure (possibly our clock or parser) is
// dropped rather than scored as forgery.
func mergeAgentDetections(wba, poppy []DetectionResult) []DetectionResult {
	all := append(append([]DetectionResult{}, wba...), poppy...)
	verified := false
	for _, d := range all {
		if v, _ := d.Details["verified"].(bool); v {
			verified = true
		}
	}
	if !verified {
		return all
	}
	out := all[:0]
	for _, d := range all {
		if v, _ := d.Details["verified"].(bool); v {
			out = append(out, d)
		}
	}
	return out
}
