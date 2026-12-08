"""Personal Agent Protocol (Poppy) tests: the shared vectors and the shared
verdict-to-detection contract. No network."""

import json
from pathlib import Path

import poppy
from testkit import TestRegistry

test = TestRegistry()
FIXTURES = Path(__file__).resolve().parent.parent / "test" / "fixtures"
VECTORS = json.loads((FIXTURES / "poppy-vectors.json").read_text())
OUTCOMES = json.loads((FIXTURES / "poppy-outcomes.json").read_text())["cases"]


def _case(name):
    return next(c for c in VECTORS["cases"] if c["name"] == name)


@test
def shared_vectors():
    assert len(VECTORS["cases"]) >= 30
    for c in VECTORS["cases"]:
        r = c["request"]
        got = poppy.verify(r["method"], r["url"], r.get("session", ""), r.get("authorization", ""), VECTORS["trusted"], VECTORS["now"])
        assert got["status"] == c["expect"]["status"], (c["name"], got)
        if got["status"] == "verified":
            assert got["client_id"] == c["expect"]["client_id"], c["name"]
            assert got["operator"] == c["expect"]["operator"], c["name"]
            assert got["delegated"] is True


@test
def nothing_verifies_without_trusted_agents():
    for c in VECTORS["cases"]:
        r = c["request"]
        got = poppy.verify(r["method"], r["url"], r.get("session", ""), r.get("authorization", ""), [], VECTORS["now"])
        assert got["status"] in ("none", "unknown_key"), (c["name"], got)


@test
def outcome_contract():
    for o in OUTCOMES:
        ds = poppy.classify({"status": o["status"], "operator": "muse.ai", "client_id": "https://muse.ai/poppy/agent.json"})
        if o["expectedCategory"] is None:
            assert ds == []
            continue
        assert len(ds) == 1
        assert ds[0]["category"] == o["expectedCategory"]
        assert ds[0]["details"]["verified"] is o["expectedVerified"]
        assert bool(ds[0]["details"].get("delegated")) is o["expectedDelegated"]
        assert o["reasonContains"] in ds[0]["reason"]


@test
def verified_under_either_protocol_wins():
    verified = poppy.classify({"status": "verified", "operator": "muse.ai"})
    forged = poppy.classify({"status": "invalid", "operator": "muse.ai"})
    wba_forged = [{"category": "bot", "details": {"verified": False}}]
    wba_verified = [{"category": "declared_ai", "details": {"verified": True}}]
    assert poppy.merge_agent_detections(wba_forged, verified) == verified
    assert poppy.merge_agent_detections(wba_verified, forged) == wba_verified
    assert len(poppy.merge_agent_detections([], forged)) == 1


@test
def request_detections_with_preloaded_keys():
    ring = poppy.Keyring(sources=[], clock=lambda: VECTORS["now"])
    ring.agents = VECTORS["trusted"]
    ring.fetched_at = VECTORS["now"]
    c = _case("valid signed-out GET")
    ds = poppy.request_detections("GET", c["request"]["url"] + "?q=1", [("poppy-session", c["request"]["session"])], ring)
    assert len(ds) == 1 and ds[0]["details"]["delegated"] is True
    assert poppy.request_detections("GET", c["request"]["url"], [("host", "shop.example")], ring) == []
    assert ring._inflight is None, "a preloaded keyring must not fetch"


@test
def fetcher_checks_client_id_and_jwks_host():
    agent = VECTORS["trusted"][0]
    meta = {"client_id": agent["client_id"], "jwks_uri": "https://muse.example/poppy/jwks.json"}
    src = {"clientId": agent["client_id"], "name": "Muse", "category": "ai_crawlers"}

    def routes(table):
        return lambda url: table[url]

    got = poppy.fetch_agent(src, routes({agent["client_id"]: meta, meta["jwks_uri"]: {"keys": agent["keys"]}}))
    assert len(got["keys"]) == len(agent["keys"])
    for bad in (
        {agent["client_id"]: {**meta, "client_id": "https://evil.example/a.json"}},
        {agent["client_id"]: {**meta, "jwks_uri": "https://evil.example/j.json"}, "https://evil.example/j.json": {"keys": agent["keys"]}},
    ):
        try:
            poppy.fetch_agent(src, routes(bad))
        except ValueError:
            continue
        raise AssertionError("accepted a bad agent document")


PoppyTests = test.testcase("PoppyTests")


if __name__ == "__main__":
    test.main()
