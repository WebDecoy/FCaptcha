"""Personal Agent Protocol (Poppy 1.0) verification.

The same rules as server-go/poppy.go and server-node/poppy.js. All three
replay test/fixtures/poppy-vectors.json and map verdicts to detections per
test/fixtures/poppy-outcomes.json.

A Poppy agent (Meta's Muse) sends a Poppy-Session JWT on each request, signed
with a short-lived P-256 key that a delegation JWT (signed with one of the
agent's published keys) authorizes. A verified session proves which agent sent
the request and that it acts for a user; it never identifies the user.
Spec: https://personalagentprotocol.org/docs/1.0/spec.

Trust is curated (CURATED). The client_id a request names is never fetched.
Not checked: aud (the business's issuer, unknowable here; htu and iat already
bind the session to this URL and minute) and jti reuse (optional in the spec).
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import re
import threading
import time
from typing import Callable, Iterable, Optional
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

SESSION_TYP = "poppy-session+jwt"
DELEGATION_TYP = "poppy-delegation+jwt"
MAX_DELEGATION_SECONDS = 24 * 60 * 60
IAT_MAX_AGE = 60
CLOCK_SKEW = 30
MAX_HEADER_BYTES = 16 * 1024
MAX_DOC_BYTES = 64 * 1024

CURATED = [
    {"clientId": "https://muse.ai/poppy/agent.json", "name": "Meta Muse", "category": "ai_crawlers"},
]


# --- encoding helpers --------------------------------------------------------

def _b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", value):
        raise ValueError("bad base64url")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _non_empty(value) -> bool:
    return isinstance(value, str) and len(value) > 0


def _parse_jws(token: str):
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
        sig = _b64url_decode(parts[2])
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return {"header": header, "payload": payload, "input": f"{parts[0]}.{parts[1]}".encode("ascii"), "sig": sig}


def thumbprint(jwk: dict) -> Optional[str]:
    """RFC 7638 SHA-256 thumbprint of an EC or RSA public key, base64url."""
    if jwk.get("kty") == "EC" and jwk.get("crv") and jwk.get("x") and jwk.get("y"):
        canon = '{"crv":%s,"kty":"EC","x":%s,"y":%s}' % (json.dumps(jwk["crv"]), json.dumps(jwk["x"]), json.dumps(jwk["y"]))
    elif jwk.get("kty") == "RSA" and jwk.get("n") and jwk.get("e"):
        canon = '{"e":%s,"kty":"RSA","n":%s}' % (json.dumps(jwk["e"]), json.dumps(jwk["n"]))
    else:
        return None
    return _b64url_encode(hashlib.sha256(canon.encode("utf-8")).digest())


def normalize_htu(raw: str) -> Optional[str]:
    """RFC 9449 section 4.3 form: lowercase scheme and host, no default port,
    empty path as "/", no query or fragment. Percent-encoding compared as sent."""
    m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://([^/?#]*)([^?#]*)", raw.strip())
    if not m:
        return None
    scheme = m.group(1).lower()
    if scheme not in ("https", "http"):
        return None
    authority = m.group(2)
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    host, port = authority, ""
    pm = re.match(r"^(.*):(\d*)$", authority)
    if pm and not authority.endswith("]"):
        host, port = pm.group(1), pm.group(2)
    host = host.lower()
    if not host:
        return None
    if (scheme == "https" and port == "443") or (scheme == "http" and port == "80"):
        port = ""
    path = m.group(3) or "/"
    return f"{scheme}://{host}{':' + port if port else ''}{path}"


def _verify_jws(token: dict, alg, key: dict) -> bool:
    data, sig = token["input"], token["sig"]
    try:
        if alg == "ES256":
            if key.get("kty") != "EC" or key.get("crv") != "P-256" or len(sig) != 64:
                return False
            x = int.from_bytes(_b64url_decode(key["x"]), "big")
            y = int.from_bytes(_b64url_decode(key["y"]), "big")
            pub = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
            der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
            pub.verify(der, data, ec.ECDSA(hashes.SHA256()))
            return True
        if alg == "PS384":
            if key.get("kty") != "RSA" or not key.get("n") or not key.get("e"):
                return False
            n_bytes = _b64url_decode(key["n"])
            if not 2048 <= len(n_bytes) * 8 <= 4096:
                return False
            pub = rsa.RSAPublicNumbers(int.from_bytes(_b64url_decode(key["e"]), "big"), int.from_bytes(n_bytes, "big")).public_key()
            pub.verify(sig, data, padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48), hashes.SHA384())
            return True
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return False
    return False


def _access_token(authz: str) -> str:
    s = (authz or "").strip()
    if " " not in s:
        return ""
    scheme, rest = s.split(" ", 1)
    if scheme.lower() not in ("bearer", "dpop"):
        return ""
    return rest.strip()


def _operator(client_id: str) -> str:
    try:
        return (urlsplit(client_id).hostname or "").lower()
    except ValueError:
        return ""


# --- verification ------------------------------------------------------------

def verify(method: str, url: str, session: str, authorization: str, agents: Iterable[dict], now: float) -> dict:
    """Return {"status": none|verified|invalid|unknown_key, ...}."""
    session = (session or "").strip()
    if not session:
        return {"status": "none"}
    if len(session) > MAX_HEADER_BYTES:
        return {"status": "unknown_key", "reason": "session header too large"}
    sess = _parse_jws(session)
    if sess is None:
        return {"status": "unknown_key", "reason": "session: not a compact JWS"}
    iss = sess["payload"].get("iss")
    if not _non_empty(iss):
        return {"status": "unknown_key", "reason": "session: no iss"}
    agent = next((a for a in (agents or []) if a.get("client_id") == iss), None)
    if agent is None:
        return {"status": "unknown_key", "reason": "untrusted agent"}
    operator = _operator(agent["client_id"])

    def invalid(reason: str) -> dict:
        return {"status": "invalid", "client_id": agent["client_id"], "operator": operator, "reason": reason}

    sh = sess["header"]
    if sh.get("typ") != SESSION_TYP:
        return invalid("session typ")
    if sh.get("alg") != "ES256":
        return invalid("session alg")
    if not _non_empty(sh.get("poppy_dlg")):
        return invalid("session has no poppy_dlg")

    dlg = _parse_jws(sh["poppy_dlg"])
    if dlg is None:
        return invalid("delegation: not a compact JWS")
    dh = dlg["header"]
    if dh.get("typ") != DELEGATION_TYP:
        return invalid("delegation typ")
    if dh.get("alg") not in ("ES256", "PS384"):
        return invalid("delegation alg")
    kid = dh.get("kid")
    signer = next((k for k in agent.get("keys", []) if _non_empty(kid) and k.get("kid") == kid), None)
    if signer is None:
        return {"status": "unknown_key", "reason": "unknown delegation kid"}
    if signer.get("alg") and signer.get("alg") != dh.get("alg"):
        return invalid("delegation alg does not match key")
    if not _verify_jws(dlg, dh.get("alg"), signer):
        return invalid("delegation signature")

    dc = dlg["payload"]
    if dc.get("iss") != iss:
        return invalid("delegation iss does not match session iss")
    if not _number(dc.get("iat")) or not _number(dc.get("exp")):
        return invalid("delegation missing iat or exp")
    d_iat, d_exp = int(dc["iat"]), int(dc["exp"])
    if d_exp <= d_iat:
        return invalid("delegation exp is not after iat")
    if d_exp - d_iat > MAX_DELEGATION_SECONDS:
        return invalid("delegation lifetime exceeds 24h")
    if now > d_exp + CLOCK_SKEW:
        return invalid("delegation expired")
    if d_iat > now + CLOCK_SKEW:
        return invalid("delegation iat in the future")
    cnf = (dc.get("cnf") or {}).get("jwk") if isinstance(dc.get("cnf"), dict) else None
    if not isinstance(cnf, dict):
        return invalid("delegation has no cnf.jwk")
    if cnf.get("d") not in (None, ""):
        return invalid("cnf.jwk contains private key material")
    if cnf.get("kty") != "EC" or cnf.get("crv") != "P-256":
        return invalid("cnf.jwk is not an EC P-256 key")

    tp = thumbprint(cnf)
    if not tp or sh.get("kid") != tp:
        return invalid("session kid is not the delegated key thumbprint")
    if not _verify_jws(sess, "ES256", cnf):
        return invalid("session signature")

    sc = sess["payload"]
    if not (_non_empty(sc.get("sid")) and _non_empty(sc.get("sub")) and _non_empty(sc.get("jti"))):
        return invalid("session missing sid, sub or jti")
    if sc.get("htm") != method:
        return invalid("htm does not match method")
    want = normalize_htu(url)
    got = normalize_htu(sc["htu"]) if isinstance(sc.get("htu"), str) else None
    if not want or not got or got != want:
        return invalid("htu does not match request")
    if not _number(sc.get("iat")):
        return invalid("session missing iat")
    s_iat = int(sc["iat"])
    if s_iat > now + CLOCK_SKEW:
        return invalid("session iat in the future")
    if now - s_iat > IAT_MAX_AGE + CLOCK_SKEW:
        return invalid("session iat too old")
    if s_iat > d_exp + CLOCK_SKEW:
        return invalid("session signed after its delegation expired")

    token = _access_token(authorization)
    if sc.get("ath") not in (None, ""):
        if not token:
            return invalid("ath present without an access token")
        if sc["ath"] != _b64url_encode(hashlib.sha256(token.encode("utf-8")).digest()):
            return invalid("ath does not match the access token")

    return {
        "status": "verified",
        "name": agent.get("name", ""),
        "category": agent.get("category", ""),
        "client_id": agent["client_id"],
        "operator": operator,
        "keyid": kid,
        "delegated": True,
    }


# --- curated agents and their keys ---------------------------------------------

def _https_json(url: str, timeout: float = 5.0) -> dict:
    """GET one https JSON document. http.client never follows redirects, which
    is what the spec asks for when fetching client_id."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError("not https")
    conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=timeout)
    try:
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        conn.request("GET", path, headers={"Accept": "application/json"})
        res = conn.getresponse()
        if res.status != 200:
            raise ValueError(f"HTTP {res.status}")
        body = res.read(MAX_DOC_BYTES + 1)
        if len(body) > MAX_DOC_BYTES:
            raise ValueError("document too large")
        return json.loads(body)
    finally:
        conn.close()


def fetch_agent(src: dict, get_json: Callable[[str], dict] = _https_json) -> dict:
    """Resolve a curated source: metadata at client_id (which must echo its own
    URL), then the JWKS at jwks_uri (https, same host)."""
    meta = get_json(src["clientId"])
    if not isinstance(meta, dict) or meta.get("client_id") != src["clientId"] or not isinstance(meta.get("jwks_uri"), str):
        raise ValueError("client_id does not match")
    cu, ju = urlsplit(src["clientId"]), urlsplit(meta["jwks_uri"])
    if ju.scheme != "https" or (ju.hostname or "").lower() != (cu.hostname or "").lower():
        raise ValueError("jwks_uri is not https on the client_id host")
    jwks = get_json(meta["jwks_uri"])
    keys = []
    for k in (jwks or {}).get("keys", []) if isinstance(jwks, dict) else []:
        if not isinstance(k, dict) or not _non_empty(k.get("kid")) or "d" in k:
            continue
        if "use" in k and k["use"] != "sig":
            continue
        is_ec = k.get("kty") == "EC" and k.get("crv") == "P-256" and k.get("alg") in (None, "ES256")
        is_rsa = k.get("kty") == "RSA" and k.get("alg") in (None, "PS384")
        if not (is_ec or is_rsa):
            continue
        keys.append({f: k[f] for f in ("kty", "crv", "x", "y", "n", "e", "kid", "alg") if f in k})
    if not keys:
        raise ValueError("no usable keys")
    return {"client_id": src["clientId"], "name": src["name"], "category": src["category"], "keys": keys}


class Keyring:
    """Curated keys, never fetched on the request path: the first Poppy request
    starts a background fetch and is reported unverified."""

    REFRESH = 6 * 60 * 60
    RETRY = 5 * 60

    def __init__(self, sources=None, get_json=_https_json, clock=time.time):
        self.sources = CURATED if sources is None else sources
        self.get_json = get_json
        self.clock = clock
        self.agents: list[dict] = []
        self.fetched_at = 0.0
        self.attempted = 0.0
        self._inflight: Optional[threading.Thread] = None
        self._lock = threading.Lock()

    def trusted(self, force: bool = False) -> list[dict]:
        with self._lock:
            now = self.clock()
            due = force or not self.fetched_at or now - self.fetched_at > self.REFRESH
            idle = self._inflight is None or not self._inflight.is_alive()
            if due and idle and (not self.attempted or now - self.attempted > self.RETRY):
                self.attempted = now
                self._inflight = threading.Thread(target=self._refresh, daemon=True)
                self._inflight.start()
            return self.agents

    def _refresh(self) -> None:
        fresh, failed = [], False
        for src in self.sources:
            try:
                fresh.append(fetch_agent(src, self.get_json))
            except Exception as exc:  # noqa: BLE001 - a failed fetch keeps the old keys
                failed = True
                print(f"[poppy] fetch {src['clientId']}: {exc}")
        with self._lock:
            have = {a["client_id"] for a in fresh}
            fresh += [a for a in self.agents if a["client_id"] not in have]
            if fresh:
                self.agents = fresh
            if not failed:
                self.fetched_at = self.clock()


KEYRING = Keyring()


# --- detections ----------------------------------------------------------------

def classify(res: dict) -> list[dict]:
    status = res.get("status")
    if status == "verified":
        return [{
            "category": "declared_ai", "score": 0.5, "confidence": 0.99,
            "reason": f"Verified AI agent (Personal Agent Protocol): {res.get('operator')}, acting for a user",
            "details": {"protocol": "poppy", "verified": True, "delegated": True, "operator": res.get("operator"),
                        "clientId": res.get("client_id"), "keyId": res.get("keyid")},
        }]
    if status == "invalid":
        return [{
            "category": "bot", "score": 0.5, "confidence": 0.5,
            "reason": f"Forged Personal Agent Protocol session (verification failed): {res.get('operator')}",
            "details": {"protocol": "poppy", "verified": False, "operator": res.get("operator"),
                        "clientId": res.get("client_id"), "error": res.get("reason")},
        }]
    if status == "unknown_key":
        return [{
            "category": "declared_ai", "score": 0.4, "confidence": 0.95,
            "reason": "Personal agent request (Personal Agent Protocol, unverified)",
            "details": {"protocol": "poppy", "verified": False},
        }]
    return []


def request_detections(method: str, url: str, headers: Iterable[tuple[str, str]], keyring: Keyring = KEYRING) -> list[dict]:
    """Verify one inbound request's Poppy-Session, if any."""
    session = authorization = ""
    for name, value in headers:
        lowered = name.lower()
        if lowered == "poppy-session":
            session = value
        elif lowered == "authorization":
            authorization = value
    if not session:
        return []
    res = verify(method, url, session, authorization, keyring.trusted(), keyring.clock())
    if res.get("status") == "unknown_key" and res.get("reason") == "unknown delegation kid":
        keyring.trusted(force=True)
    return classify(res)


def merge_agent_detections(wba: list[dict], poppy: list[dict]) -> list[dict]:
    """A valid signature under either protocol can only come from the operator,
    so when one verified, the other's failure is dropped."""
    combined = list(wba or []) + list(poppy or [])
    if any((d.get("details") or {}).get("verified") is True for d in combined):
        return [d for d in combined if (d.get("details") or {}).get("verified") is True]
    return combined
