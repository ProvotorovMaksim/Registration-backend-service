import os, time, json, re, jwt
from uuid import uuid4
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from fastapi import HTTPException
from pathlib import Path


def check(ok, status=400):
    if not ok:
        raise HTTPException(status, "Request rejected")


class Signing:
    def __init__(self):
        self.issuer = os.environ["IDENTITY_ISSUER"]
        u = urlsplit(self.issuer)
        check(u.scheme == "https" and u.hostname and not (
            u.username or u.password or u.path or u.query or u.fragment
        ))
        check(not os.getenv("JWT_SECRET_KEY") and os.getenv("ALGORITHM", "RS256") == "RS256")
        self.kid = os.environ["SIGNING_KID"]
        self.key = load_pem_private_key(
            Path(os.environ["SIGNING_FILE"]).read_bytes(), None
        )
        check(
            isinstance(self.key, RSAPrivateKey) and self.key.key_size >= 2048 and re.fullmatch("[a-zA-Z0-9_-]{1,64}", self.kid)
        )
        self.keys = {self.kid: self.key.public_key()}
        # Compose may provide an empty variable when no rollover keys exist.
        # Treat that as an empty key set instead of attempting json.loads("").
        verify_jwks = os.getenv("VERIFY_JWKS") or "{}"
        for k, v in json.loads(verify_jwks).items():
            check(
                k not in self.keys and set(v) == {"kty", "n", "e"} and v["kty"] == "RSA"
            )
            self.keys[k] = jwt.algorithms.RSAAlgorithm.from_jwk(v)
            check(self.keys[k].key_size >= 2048 and re.fullmatch("[a-zA-Z0-9_-]{1,64}", k))
        check(len(self.keys) <= 8)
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

    def _sign(self, kind, sub, client, aud, scope, ttl=300, **extra):
        now = int(time.time())
        check(0 < ttl <= 300)
        check(isinstance(aud, str) and aud.strip() and isinstance(scope, (set, list))
              and scope and all(isinstance(s, str) and re.fullmatch("[a-z:-]+", s) for s in scope), 403)
        claims = dict(
            iss=self.issuer,
            aud=aud,
            sub=str(sub),
            token_kind=kind,
            client_id=client,
            scope=" ".join(sorted(scope)),
            exp=now + ttl,
            iat=now,
            **extra,
        )
        claims.setdefault("jti", str(uuid4()))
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

    def sign(self, kind, sub, client, aud, scope, ttl=300, **extra):
        # Admin tokens can only be minted by the explicit owner-approved
        # step-up procedure below, never by a generic client-credentials path.
        check(kind != "admin", 403)
        return self._sign(kind, sub, client, aud, scope, ttl, **extra)

    def sign_admin(self, operator_id, grant_id, token_jti, capability, approval_ref,
                   ttl=300, products=(1,)):
        """Mint a bounded step-up token for an already-approved Billing grant.

        This is an owner-workflow helper, not an HTTP endpoint. Billing remains
        responsible for atomically consuming/revoking the corresponding grant.
        """
        check(
            isinstance(operator_id, int) and operator_id > 0
            and isinstance(token_jti, str) and token_jti
            and isinstance(approval_ref, str) and approval_ref
            and capability in {"refunds:create", "refunds:reconcile", "tariffs:write"}
            and isinstance(products, (set, list, tuple)) and products,
            403,
        )
        check(re.fullmatch(r"[0-9a-fA-F-]{36}", str(grant_id)), 403)
        check(re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", token_jti), 403)
        return self._sign(
            "admin", operator_id, "operations", "billing", {"billing:" + capability},
            ttl, products=list(products), amr=["mfa"], acr="urn:platform:step-up",
            admin_grant_id=str(grant_id), admin_approval_ref=approval_ref,
            jti=token_jti,
        )

    def read(self, t, aud, kind, scope):
        try:
            check(len(t) <= 8192, 401)
            h = jwt.get_unverified_header(t)
            check(
                set(h) == {"kid", "alg", "typ"}
                and h["alg"] == "RS256" and h["typ"] == "at+jwt"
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
            required = {scope} if isinstance(scope, str) else set(scope)
            check(required and isinstance(a["scope"], str) and
                  re.fullmatch("[a-z:-]+( [a-z:-]+)*", a["scope"]) and
                  required <= set(a["scope"].split()), 403)
            return a
        except (jwt.PyJWTError, ValueError, TypeError, KeyError):
            raise HTTPException(401) from None
