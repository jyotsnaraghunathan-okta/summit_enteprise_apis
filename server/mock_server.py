"""Spec-driven Summit API server (stdlib only).

Serves every path in an OpenAPI spec under the spec's server base path, returning
realistic, deterministic sample data generated from the response schemas.
Authentication is taken from the spec's global `security`:
  * http bearer scheme (API key) -> `Authorization: Bearer <key>` must be a key listed in env SUMMIT_API_KEYS
  * oauth2 scheme -> request must send an Okta-issued RS256 JWT access token; it is verified
    against the issuer's JWKS (signature, iss, aud, exp/nbf, and the operation's scope).
    The expected audience comes from env SUMMIT_AUDIENCE. The expected issuer comes from env
    SUMMIT_ISSUER (the Okta authorization server URL); if unset it falls back to the issuer in the spec.

Usage: python3 -I mock_server.py <spec.json> [port]
  port defaults to env PORT (set by Render); bind address defaults to 127.0.0.1 (env HOST=0.0.0.0 to expose).
"""
import base64, hashlib, hmac, json, os, random, re, sys, time, zlib, datetime
import ssl, subprocess, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

COMPANIES = ["Apex Construction", "Ridgeline Equipment", "Ironbridge Contractors", "Blue Mesa Landscaping",
             "Northern Lights Events", "Cascade Builders", "Harborview Marine", "Prairie Farm Supply"]
FIRST = ["Alex", "Priya", "Marcus", "Elena", "Jordan", "Sam", "Noor", "Chen"]
LAST = ["Nguyen", "Patel", "Okafor", "Rossi", "Kim", "Silva", "Hughes", "Walker"]
PRODUCTS = ["Compact Excavator CX35", "Scissor Lift SL26", "Generator 7.5kW", "Plate Compactor PC60",
            "Concrete Mixer CM9", "Pressure Washer PW3000", "Skid Steer SS50", "Telehandler TH10"]
CITIES = [("Denver", "CO"), ("Austin", "TX"), ("Portland", "OR"), ("Columbus", "OH"), ("Raleigh", "NC")]
STREETS = ["Industrial Way", "Main St", "Commerce Dr", "Harbor Rd", "Depot Ln"]

# ------------------------------------------------------------------ auth
class AuthError(Exception):
    def __init__(self, status, msg):
        self.status, self.msg = status, msg

def b64d(x):
    return base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))

_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")

def rsa_verify_rs256(n, e, signing_input, sig):
    k = (n.bit_length() + 7) // 8
    if len(sig) != k: return False
    em = pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big")
    digest = hashlib.sha256(signing_input).digest()
    t = _SHA256_PREFIX + digest
    expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return hmac.compare_digest(em, expected)

def fetch_jwks(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return json.load(r)
    except urllib.error.URLError as e:
        # python.org builds on macOS ship without CA certs; fall back to curl, which uses the
        # system trust store. TLS verification stays on.
        if not isinstance(getattr(e, "reason", None), ssl.SSLError): raise
        out = subprocess.run(["curl", "-fsS", "--max-time", "5", url], capture_output=True, check=True)
        return json.loads(out.stdout)

class JwtValidator:
    def __init__(self, issuer, audience):
        self.issuer, self.audience = issuer, audience
        self.jwks_url = issuer + "/v1/keys"
        self.keys, self.last_fetch = {}, 0.0

    def key_for(self, kid):
        if kid not in self.keys and time.time() - self.last_fetch > 30:   # refresh at most every 30s
            self.last_fetch = time.time()
            try: jwks = fetch_jwks(self.jwks_url)
            except Exception:
                self.last_fetch = time.time() - 25    # retry in ~5s after a failure
                raise AuthError(503, "Unable to fetch signing keys")
            self.keys = {k["kid"]: k for k in jwks.get("keys", []) if k.get("kty") == "RSA"}
        if kid not in self.keys: raise AuthError(401, "Unknown signing key")
        return self.keys[kid]

    def validate(self, token, required_scopes):
        try:
            h64, p64, s64 = token.split(".")
            header, claims, sig = json.loads(b64d(h64)), json.loads(b64d(p64)), b64d(s64)
        except Exception:
            raise AuthError(401, "Malformed token")
        if header.get("alg") != "RS256": raise AuthError(401, "Unsupported token algorithm")
        jwk = self.key_for(header.get("kid"))
        n, e = int.from_bytes(b64d(jwk["n"]), "big"), int.from_bytes(b64d(jwk["e"]), "big")
        if not rsa_verify_rs256(n, e, f"{h64}.{p64}".encode(), sig): raise AuthError(401, "Invalid token signature")
        now = time.time()
        if claims.get("iss") != self.issuer: raise AuthError(401, "Wrong token issuer")
        aud = claims.get("aud")
        if self.audience not in (aud if isinstance(aud, list) else [aud]): raise AuthError(401, "Wrong token audience")
        if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] < now - 60: raise AuthError(401, "Token expired")
        if claims.get("nbf", 0) > now + 60: raise AuthError(401, "Token not yet valid")
        granted = claims.get("scp") or claims.get("scope") or []
        if isinstance(granted, str): granted = granted.split()
        missing = [sc for sc in required_scopes if sc not in granted]
        if missing: raise AuthError(403, "Missing required scope: " + " ".join(missing))
        return claims

def make_authenticator(spec):
    """Returns authenticate(headers, op) that raises AuthError, based on the spec's global security."""
    scheme_name = next(iter(spec["security"][0]))
    scheme = spec["components"]["securitySchemes"][scheme_name]
    if scheme["type"] == "http" and scheme.get("scheme") == "bearer":
        keys = [k.strip() for k in os.environ.get("SUMMIT_API_KEYS", "").split(",") if k.strip()]
        if not keys: sys.exit("Set SUMMIT_API_KEYS (comma-separated list of valid API keys) before starting this API.")
        def authenticate(headers, op):
            auth = headers.get("Authorization", "")
            given = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            if not given or not any(hmac.compare_digest(given.encode(), k.encode()) for k in keys):
                raise AuthError(401, "Missing or invalid API key (send it as 'Authorization: Bearer <api-key>')")
        return authenticate
    if scheme["type"] == "oauth2":
        audience = os.environ.get("SUMMIT_AUDIENCE")
        if not audience: sys.exit("Set SUMMIT_AUDIENCE to the audience configured on the Okta authorization server.")
        flow = next(iter(scheme["flows"].values()))
        issuer = os.environ.get("SUMMIT_ISSUER", "").strip().rstrip("/") or flow["tokenUrl"].rsplit("/v1/", 1)[0]
        if not issuer.startswith("https://"): sys.exit("SUMMIT_ISSUER must be an https:// URL, e.g. https://<org>.okta.com/oauth2/<authServerId>")
        print(f"Validating JWTs from issuer {issuer} (audience {audience})")
        validator = JwtValidator(issuer, audience)
        def authenticate(headers, op):
            auth = headers.get("Authorization", "")
            if not auth.lower().startswith("bearer "): raise AuthError(401, "Missing bearer token")
            scopes = (op.get("security") or spec["security"])[0].get(scheme_name, [])
            validator.validate(auth[7:].strip(), scopes)
        return authenticate
    sys.exit(f"Unsupported security scheme type: {scheme['type']}")

class Gen:
    def __init__(self, spec, rng):
        self.spec, self.rng = spec, rng

    def resolve(self, s):
        while "$ref" in s:
            node = self.spec
            for part in s["$ref"][2:].split("/"):
                node = node[part]
            s = node
        return s

    def value(self, schema, key="", depth=0):
        s = self.resolve(schema)
        r = self.rng
        if "enum" in s: return r.choice(s["enum"])
        t = s.get("type")
        if t == "object" or "properties" in s:
            if depth > 6: return {}
            return {k: self.value(v, k, depth + 1) for k, v in s.get("properties", {}).items()}
        if t == "array":
            n = 5 if key == "data" else 3
            return [self.value(s["items"], key, depth + 1) for _ in range(n)]
        if t == "boolean": return r.random() < 0.3 if key.lower().startswith("is") else r.random() < 0.5
        if t == "integer":
            if key in ("page",): return 1
            if key == "pageSize": return 50
            if key == "totalItems": return 5
            if key == "totalPages": return 1
            if key.lower() in ("leadtimedays",): return r.randint(2, 30)
            return r.randint(1, 100)
        if t == "number":
            if "pct" in key.lower(): return r.choice([0, 5, 10])
            if "rate" in key.lower(): return round(r.uniform(40, 400), 2)
            if "weight" in key.lower(): return round(r.uniform(5, 2500), 1)
            return round(r.uniform(25, 25000), 2)
        return self.string(s, key)

    def string(self, s, key):
        r, k = self.rng, key.lower()
        fmt = s.get("format")
        if fmt == "date" or k.endswith("date") or k in ("from", "to", "asof"):
            return (datetime.date(2026, 12, 16) - datetime.timedelta(days=r.randint(0, 365))).isoformat()
        if fmt == "date-time" or k.endswith("at") or k == "timestamp":
            return (datetime.datetime(2026, 12, 16, 12) - datetime.timedelta(hours=r.randint(0, 8000))).strftime("%Y-%m-%dT%H:%M:%SZ")
        if k.endswith("id") and k != "id":
            return f"{re.sub('id$', '', key)[:4].upper() or 'ID'}-{r.randint(1000, 9999)}"
        if k.endswith("number") and "serial" not in k and "tracking" not in k:
            return f"{key[:2].upper()}-{r.randint(100000, 999999)}"
        if "serial" in k: return f"SN{r.randint(10**7, 10**8 - 1)}"
        if "tracking" in k: return f"1Z{r.randint(10**9, 10**10 - 1)}"
        if k == "sku": return f"SM-{r.randint(1000, 9999)}"
        if "email" in k: return f"{r.choice(FIRST).lower()}.{r.choice(LAST).lower()}@example.com"
        if "phone" in k or k == "mobile": return f"+1-555-{r.randint(100, 999)}-{r.randint(1000, 9999)}"
        if k == "firstname": return r.choice(FIRST)
        if k == "lastname": return r.choice(LAST)
        if k == "companyname": return r.choice(COMPANIES)
        if k in ("name", "productname"): return r.choice(PRODUCTS)
        if k in ("author", "performedby", "assignedto", "managerid", "accountmanagerid", "contactname"):
            return f"{r.choice(FIRST)} {r.choice(LAST)}"
        if k == "city": return r.choice(CITIES)[0]
        if k == "state": return r.choice(CITIES)[1]
        if k == "country": return "US"
        if k == "postalcode": return f"{r.randint(10000, 99999)}"
        if k in ("line1",): return f"{r.randint(10, 9999)} {r.choice(STREETS)}"
        if k == "currency": return "USD"
        if k == "website": return "https://www.example.com"
        if k == "brand": return r.choice(["Kubota", "JLG", "Honda", "Wacker Neuson", "Bobcat"])
        if k == "unitofmeasure": return "each"
        if k in ("description", "notes", "text", "reason"): return "Sample text generated for demo data."
        if k == "taxid": return f"{r.randint(10, 99)}-{r.randint(1000000, 9999999)}"
        return f"{key or 'value'}-{r.randint(1, 999)}"

def json_schema_of(op, code):
    return (((op.get("responses", {}).get(code) or {}).get("content") or {}).get("application/json") or {}).get("schema")

def build_routes(spec):
    base = spec["servers"][0]["url"].rstrip("/")
    routes = []
    for path, item in spec["paths"].items():
        rx = re.compile("^" + base + re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", path) + "/?$")
        # prefer static paths over parameterised ones
        routes.append((path.count("{"), rx, path, item))
    routes.sort(key=lambda r: r[0])
    return routes

def make_handler(spec):
    routes = build_routes(spec)
    authenticate = make_authenticator(spec)

    class H(BaseHTTPRequestHandler):
        def log_message(self, fmt, *a): print(f"{self.command} {self.path} -> {a[1] if len(a) > 1 else ''}")

        def send(self, code, payload=None, ctype="application/json"):
            if isinstance(payload, (dict, list)): payload = json.dumps(payload, indent=2).encode()
            elif isinstance(payload, str): payload = payload.encode()
            self.send_response(code)
            if payload is not None:
                self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if payload is not None: self.wfile.write(payload)

        def err(self, code, msg):
            self.send(code, {"code": str(code), "message": msg})

        def handle_any(self):
            u = urlparse(self.path)
            method = self.command.lower()
            body_len = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(body_len) if body_len else b""
            if u.path == "/healthz":
                return self.send(200, {"status": "ok"})   # unauthenticated, for hosting health checks
            if u.path.endswith("/openapi.json"):
                return self.send(200, spec)   # the spec itself is public
            for _, rx, path, item in routes:
                m = rx.match(u.path)
                if not m: continue
                op = item.get(method)
                if not op: return self.err(405, f"{method.upper()} not allowed on {path}")
                try: authenticate(self.headers, op)
                except AuthError as a: return self.err(a.status, a.msg)
                body = {}
                if raw:
                    try: body = json.loads(raw)
                    except ValueError: return self.err(400, "Body is not valid JSON")
                codes = sorted(c for c in op["responses"] if c.startswith("2"))
                code = codes[0]
                if code == "204": return self.send(204)
                q = parse_qs(u.query)
                rng = random.Random(zlib.crc32(f"{path}|{sorted(m.groupdict().items())}".encode()))
                g = Gen(spec, rng)
                content = (op["responses"][code].get("content") or {})
                if "application/json" not in content:
                    if content: return self.send(200, "id,name,status\nPG-1001,Sample,active\n", "text/csv")
                    return self.send(int(code))
                data = g.value(json_schema_of(op, code))
                # make the response consistent with the request
                if isinstance(data, dict):
                    for k, v in m.groupdict().items():
                        if k in data: data[k] = v
                    if isinstance(body, dict): data.update({k: v for k, v in body.items() if k in data or True})
                    if "page" in data and "page" in q: data["page"] = int(q["page"][0])
                    if "pageSize" in data and "pageSize" in q: data["pageSize"] = int(q["pageSize"][0])
                if isinstance(data, list):
                    for k, v in q.items():
                        for row in data:
                            if isinstance(row, dict) and k in row and not isinstance(row[k], (dict, list)): row[k] = v[0]
                return self.send(int(code), data)
            self.err(404, f"No route for {u.path}")

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = handle_any

    return H

if __name__ == "__main__":
    spec = json.load(open(sys.argv[1]))
    port = int(sys.argv[2]) if len(sys.argv) > 2 else int(os.environ.get("PORT", "8000"))
    host = os.environ.get("HOST", "127.0.0.1")   # set HOST=0.0.0.0 when hosting (e.g. Render)
    print(f"{spec['info']['title']} on http://{host}:{port}{spec['servers'][0]['url']}  (spec at .../openapi.json)")
    ThreadingHTTPServer((host, port), make_handler(spec)).serve_forever()
