package main

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

type poppyVectorFile struct {
	Now     int64        `json:"now"`
	Trusted []PoppyAgent `json:"trusted"`
	Cases   []struct {
		Name    string `json:"name"`
		Request struct {
			Method, URL, Session, Authorization string
		} `json:"request"`
		Expect struct {
			Status    PoppyStatus `json:"status"`
			ClientID  string      `json:"client_id"`
			Operator  string      `json:"operator"`
			Delegated bool        `json:"delegated"`
		} `json:"expect"`
	} `json:"cases"`
}

func loadPoppyFixture(t *testing.T) poppyVectorFile {
	t.Helper()
	raw, err := os.ReadFile("../test/fixtures/poppy-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v poppyVectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) < 30 {
		t.Fatalf("only %d vectors", len(v.Cases))
	}
	return v
}

func TestPoppyVectors(t *testing.T) {
	v := loadPoppyFixture(t)
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			got := VerifyPoppy(PoppyRequest{Method: c.Request.Method, URL: c.Request.URL, Session: c.Request.Session, Authorization: c.Request.Authorization}, v.Trusted, time.Unix(v.Now, 0))
			if got.Status != c.Expect.Status || got.ClientID != c.Expect.ClientID || got.Operator != c.Expect.Operator || got.Delegated != c.Expect.Delegated {
				t.Fatalf("got %+v, want %+v", got, c.Expect)
			}
		})
	}
}

func TestPoppyOutcomes(t *testing.T) {
	raw, err := os.ReadFile("../test/fixtures/poppy-outcomes.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []struct {
			Status            PoppyStatus `json:"status"`
			ExpectedCategory  *string     `json:"expectedCategory"`
			ExpectedVerified  bool        `json:"expectedVerified"`
			ExpectedDelegated bool        `json:"expectedDelegated"`
			ReasonContains    string      `json:"reasonContains"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Cases {
		ds := classifyPoppy(PoppyResult{Status: c.Status, Operator: "muse.ai", ClientID: "https://muse.ai/poppy/agent.json"})
		if c.ExpectedCategory == nil {
			if len(ds) != 0 {
				t.Fatalf("%s: %+v", c.Status, ds)
			}
			continue
		}
		if len(ds) != 1 || string(ds[0].Category) != *c.ExpectedCategory || !strings.Contains(ds[0].Reason, c.ReasonContains) {
			t.Fatalf("%s: %+v", c.Status, ds)
		}
		verified, _ := ds[0].Details["verified"].(bool)
		delegated, _ := ds[0].Details["delegated"].(bool)
		if verified != c.ExpectedVerified || delegated != c.ExpectedDelegated {
			t.Fatalf("%s: verified=%v delegated=%v", c.Status, verified, delegated)
		}
	}
}

func TestMergeAgentDetections(t *testing.T) {
	verified := classifyPoppy(PoppyResult{Status: PoppyStatusVerified, Operator: "muse.ai"})
	forged := classifyPoppy(PoppyResult{Status: PoppyStatusInvalid, Operator: "muse.ai"})
	presence := classifyPoppy(PoppyResult{Status: PoppyStatusUnknownKey})
	wbaVerified := []DetectionResult{webBotAuthVerified("https://muse.ai", "k", "ed25519")}
	wbaForged := []DetectionResult{webBotAuthForgedDetection("https://muse.ai", nil)}

	if got := mergeAgentDetections(wbaVerified, forged); len(got) != 1 || got[0].Category != CategoryDeclaredAI {
		t.Fatalf("web bot auth verified should drop the poppy failure: %+v", got)
	}
	if got := mergeAgentDetections(wbaForged, verified); len(got) != 1 || got[0].Details["protocol"] != "poppy" {
		t.Fatalf("poppy verified should drop the web bot auth failure: %+v", got)
	}
	if got := mergeAgentDetections(nil, forged); len(got) != 1 || got[0].Category != CategoryBot {
		t.Fatalf("a lone forgery must be scored: %+v", got)
	}
	if got := mergeAgentDetections(wbaForged, presence); len(got) != 2 {
		t.Fatalf("nothing verified: keep both: %+v", got)
	}
}

// Through the HTTP layer: the URL rebuilt from Host, path and
// X-Forwarded-Proto is what htu is compared with.
func TestPoppyDetectionsFromRequest(t *testing.T) {
	v := loadPoppyFixture(t)
	k := newPoppyKeyring(nil, nil)
	k.agents, k.fetchedAt = v.Trusted, time.Unix(v.Now, 0)
	k.now = func() time.Time { return time.Unix(v.Now, 0) }

	for _, c := range v.Cases {
		if c.Name != "valid signed-out GET" && c.Name != "htu other host" && c.Name != "no header" {
			continue
		}
		u, _ := url.Parse(c.Request.URL)
		r := httptest.NewRequest(c.Request.Method, u.RequestURI(), nil)
		r.Host = u.Host
		r.Header.Set("X-Forwarded-Proto", "https")
		if c.Request.Session != "" {
			r.Header.Set(poppySessionHeader, c.Request.Session)
		}
		ds := poppyDetections(k, r)
		switch c.Expect.Status {
		case PoppyStatusVerified:
			if len(ds) != 1 || ds[0].Details["delegated"] != true {
				t.Fatalf("%s: %+v", c.Name, ds)
			}
		case PoppyStatusInvalid:
			if len(ds) != 1 || ds[0].Category != CategoryBot {
				t.Fatalf("%s: %+v", c.Name, ds)
			}
		case PoppyStatusNone:
			if len(ds) != 0 {
				t.Fatalf("%s: %+v", c.Name, ds)
			}
		}
	}
	if k.inflight {
		t.Fatal("a preloaded keyring started a fetch")
	}
}
