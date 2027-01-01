"""Old module names must never expose an alternate login or token issuer."""
import secrets
import time
import jwt
import pytest
from fastapi import HTTPException
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption

from main import app
from identity_api import app as identity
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
    admin = keys.sign_admin(
        5,
        "00000000-0000-0000-0000-000000000005",
        "admin-jti-test",
        "refunds:create",
        "ticket-test-1",
    )["access_token"]
    claims_admin = jwt.decode(admin, options={"verify_signature": False})
    assert claims_admin["token_kind"] == "admin"
    assert claims_admin["amr"] == ["mfa"]
    assert claims_admin["acr"] == "urn:platform:step-up"
    assert claims_admin["admin_grant_id"] == "00000000-0000-0000-0000-000000000005"
    monkeypatch.setenv("ALGORITHM", "HS256")
    with pytest.raises(HTTPException):
        Signing()
