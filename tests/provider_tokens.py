"""An identity provider for tests: it signs tokens and checks its own signatures.

The signature is an HMAC, so no JWT library is needed. Receivers never look at
it: ``verify`` is the application's, and theirs to trust.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from base64 import urlsafe_b64decode, urlsafe_b64encode
from collections.abc import Mapping
from urllib.parse import urlencode


def encoded(value: object) -> str:
    raw = value if isinstance(value, bytes) else json.dumps(value).encode()
    return urlsafe_b64encode(raw).rstrip(b"=").decode()


def decoded(part: str) -> object:
    return json.loads(urlsafe_b64decode(part + "=" * (-len(part) % 4)))


class BadSignature(Exception):
    """What a JWT library raises for a token that is not genuine."""


class Provider:
    def __init__(self, key: bytes = b"the provider's own signing key") -> None:
        self.key = key
        self.verified = 0

    def token(self, claims: Mapping[str, object], typ: str | None = None, **header: object) -> str:
        head = {"alg": "HS256", **({} if typ is None else {"typ": typ}), **header}
        signed = f"{encoded(head)}.{encoded(claims)}"
        return f"{signed}.{encoded(self._signature(signed))}"

    def _signature(self, signed: str) -> bytes:
        return hmac.digest(self.key, signed.encode(), hashlib.sha256)

    def verify(self, token: str) -> Mapping[str, object]:
        self.verified += 1
        signed, _, signature = token.rpartition(".")
        if not hmac.compare_digest(encoded(self._signature(signed)), signature):
            raise BadSignature
        claims = decoded(signed.partition(".")[2])
        assert isinstance(claims, dict)
        return claims


FORM = "application/x-www-form-urlencoded"
EVENT = "application/secevent+jwt"
JSON = "application/json"


def form(token: str, **more: str) -> bytes:
    return urlencode({"logout_token": token, **more}).encode()
