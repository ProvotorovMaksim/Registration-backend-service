import os, time, json, re, jwt
from uuid import uuid4
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from fastapi import HTTPException
from pathlib import Path


def check(ok, status=400):
    if not ok:
        raise HTTPException(status, "Request rejected")


class Signing:
    def __init__(self):
        self.issuer = os.environ["IDENTITY_ISSUER"]
        check(self.issuer.startswith("https://"))
        self.kid = os.environ["SIGNING_KID"]
        self.key = load_pem_private_key(
            Path(os.environ["SIGNING_FILE"]).read_bytes(), None
        )
        check(
            self.key.key_size >= 2048 and re.fullmatch("[a-zA-Z0-9_-]{1,64}", self.kid)
        )
        self.keys = {self.kid: self.key.public_key()}
        for k, v in json.loads(os.getenv("VERIFY_JWKS", "{}")).items():
            check(
                k not in self.keys and set(v) == {"kty", "n", "e"} and v["kty"] == "RSA"
            )
            self.keys[k] = jwt.algorithms.RSAAlgorithm.from_jwk(v)
        self.denied = set(os.getenv("REVOKED_KIDS", "").split())
        check(self.kid not in self.denied)

    def public(self):
        return {
            "keys": [
                dict(
                    {
                        field: value
                        for field, value in json.loads(
                            jwt.algorithms.RSAAlgorithm.to_jwk(key)
                        ).items()
                        if field in ("kty", "n", "e")
                    },
                    kid=k,
                    use="sig",
                    alg="RS256",
                )
                for k, key in self.keys.items()
                if k not in self.denied
            ]
        }

    def sign(self, kind, sub, client, aud, scope, ttl=300, **extra):
        now = int(time.time())
        check(0 < ttl <= 300)
        claims = dict(
            iss=self.issuer,
            aud=aud,
            sub=str(sub),
            token_kind=kind,
            client_id=client,
            scope=" ".join(sorted(scope)),
            exp=now + ttl,
            iat=now,
            jti=str(uuid4()),
            **extra,
        )
        return dict(
            access_token=jwt.encode(
                claims,
                self.key,
                algorithm="RS256",
                headers={"kid": self.kid, "typ": "at+jwt"},
            ),
            expires_in=ttl,
            token_type="Bearer",
            scope=claims["scope"],
        )

    def read(self, t, aud, kind, scope=None):
        try:
            check(len(t) <= 8192, 401)
            h = jwt.get_unverified_header(t)
            check(
                set(h) == {"kid", "alg", "typ"}
                and h["typ"] == "at+jwt"
                and h["kid"] not in self.denied,
                401,
            )
            a = jwt.decode(
                t,
                self.keys[h["kid"]],
                issuer=self.issuer,
                audience=aud,
                algorithms=["RS256"],
                options={
                    "strict_aud": True,
                    "require": "iss aud sub iat exp jti client_id token_kind scope".split(),
                },
            )
            check(
                a["token_kind"] == kind
                and (kind != "user" or re.fullmatch("[1-9][0-9]{0,9}", a["sub"])),
                403,
            )
            check(not scope or scope in a["scope"].split(), 403)
            return a
        except (jwt.PyJWTError, ValueError, TypeError, KeyError):
            raise HTTPException(401) from None
