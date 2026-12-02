"""Print fresh demo JWTs to paste into the Static Analysis tab.

Run right before the demo so the time-based tokens are not expired:
    python demo_tokens.py
"""
import base64
import json
import time
import warnings

import jwt

warnings.filterwarnings("ignore")
NOW = int(time.time())
STRONG = "k9$Vq2!xLr8#Tz4@pW7&nB1^mE6*hY3%ZaCdEf"


def _b64(o):
    return base64.urlsafe_b64encode(json.dumps(o, separators=(",", ":")).encode()).rstrip(b"=").decode()


def show(title, token, hint):
    print(f"\n# {title}\n# -> {hint}\n{token}")


# 1) alg=none, forged admin (no exp, never goes stale)
show("alg=none (forged admin)",
     _b64({"alg": "none", "typ": "JWT"}) + "." + _b64({"sub": "alice", "role": "admin"}) + ".",
     "ALG_NONE (CRITICAL) + missing exp/aud/iss")

# 2) weak HMAC key + password in payload
show("Weak key + sensitive data",
     jwt.encode({"iss": "https://auth.lab.local", "aud": "api", "sub": "bob",
                 "password": "hunter2", "iat": NOW, "exp": NOW + 900}, "changeme", algorithm="HS256"),
     "WEAK_KEY (CRITICAL, secret recovered) + SENSITIVE_DATA")

# 3) sensitive value by pattern (SSN under a non-obvious key) + long lifetime
show("Sensitive value by pattern + long lifetime",
     jwt.encode({"iss": "i", "aud": "a", "sub": "dave", "ref_no": "10000000146",
                 "iat": NOW, "exp": NOW + 400 * 86400}, STRONG, algorithm="HS256"),
     "SENSITIVE_DATA (TC Kimlik No caught by value) + LONG_LIFETIME")

# 4) clean, valid token
show("Clean / secure token",
     jwt.encode({"iss": "https://auth.lab.local", "aud": "tokenguard-api", "sub": "carol",
                 "iat": NOW, "nbf": NOW, "exp": NOW + 900}, STRONG, algorithm="HS256"),
     "No issues found (also use for the algorithm-confusion demo: set Expected algorithms = RS256)")

print("\n(Tip: alg=none can also be loaded with the 'Load sample' button in the tab.)")
