"""Old module names must never expose an alternate login or token issuer."""
import secrets
import time
import jwt
import pytest
from fastapi import HTTPException
from starlette.requests import Request
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption

from main import app
from identity_api import app as identity
from identity_api import _bootstrap_secret
from identity_keys import Signing


def test_single_application():
    assert app is identity
    paths = app.openapi()["paths"]
    assert set(paths["/login"]) == {"get"} and "/me" not in paths
    assert "202" in paths["/register"]["post"]["responses"]


def test_only_scoped_access(monkeypatch, tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path = tmp_path / "key"
    path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    monkeypatch.setenv("SIGNING_FILE", str(path))
    monkeypatch.setenv("SIGNING_KID", "test")
    monkeypatch.setenv("IDENTITY_ISSUER", "https://identity.test")
    keys = Signing()
    scope = "identity:me:read"
    valid = keys.sign("user", 5, "shop", "identity", [scope])["access_token"]
    assert keys.read(valid, "identity", "user", scope)["sub"] == "5"
    headers = {"kid": "test", "typ": "at+jwt"}
    claims = dict(iss=keys.issuer, aud="identity", sub="5", client_id="shop",
                  iat=int(time.time()), exp=int(time.time())+120, jti="test",
                  token_kind="user", scope=scope)
    invalid = [jwt.encode(claims, secrets.token_bytes(32), algorithm="HS256", headers=headers)]
    for overrides in [dict(aud=["identity"]), dict(aud="billing"), dict(scope=""),
                      dict(scope="identity:me:readall")]:
        invalid.append(jwt.encode({**claims, **overrides}, key, algorithm="RS256", headers=headers))
    for token in invalid:
        with pytest.raises(HTTPException):
            keys.read(token, "identity", "user", scope)
    with pytest.raises(HTTPException):
        keys.read(valid, "identity", "user", set())
    with pytest.raises(HTTPException):
        keys.sign("user", 5, "shop", "identity", [])
    with pytest.raises(HTTPException):
        keys.sign("admin", 5, "operations", "billing", ["billing:refunds:create"])
    # No helper may manufacture MFA/step-up claims without a real operator
    # confirmation integrated by the deployment.
    with pytest.raises(HTTPException):
        keys.sign_admin(
            5,
            "00000000-0000-0000-0000-000000000005",
            "admin-jti-test",
            "refunds:create",
            "ticket-test-1",
        )
    issued = keys.sign_admin_confirmed(
        operator_id=5,
        client="control-center",
        aud="billing",
        scope=["refunds:create"],
        grant_id="00000000-0000-0000-0000-000000000005",
        token_jti="00000000-0000-0000-0000-000000000006",
        confirmation_id="00000000-0000-0000-0000-000000000007",
        operation="refund.create",
        resource="payment-1",
        params_sha256="0" * 64,
        roles=["Owner"],
    )
    claims = jwt.decode(
        issued["access_token"], key.public_key(), algorithms=["RS256"],
        audience="billing", issuer="https://identity.test",
    )
    assert claims["sub"] == "5" and claims["operator_id"] == "5"
    assert claims["amr"] == ["webauthn"] and claims["approval_ref"].endswith("0007")
    assert claims["jti"].endswith("0006")
    assert claims["client_id"] == "control-center"
    assert claims["act"] == {"sub": "svc:control-center"}
    assert claims["operation"] == "refund.create"
    assert claims["roles"] == ["Owner"]
    monkeypatch.setenv("ALGORITHM", "HS256")
    with pytest.raises(HTTPException):
        Signing()


def test_passkey_bootstrap_is_out_of_band_and_not_replayable(monkeypatch):
    monkeypatch.setenv("WEBAUTHN_BOOTSTRAP_TOKEN", "synthetic-bootstrap-only")
    monkeypatch.setenv("WEBAUTHN_BOOTSTRAP_UID", "7")
    wrong = Request({"type": "http", "headers": [(b"x-identity-bootstrap", b"wrong")]})
    with pytest.raises(HTTPException):
        _bootstrap_secret(wrong)
    ordinary = Request({"type": "http", "headers": []})
    with pytest.raises(HTTPException):
        _bootstrap_secret(ordinary)
    trusted = Request({"type": "http", "headers": [(b"x-identity-bootstrap", b"synthetic-bootstrap-only")]})
    token_hash, uid = _bootstrap_secret(trusted)
    assert uid == 7 and len(token_hash) == 32
