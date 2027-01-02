import os, asyncpg, secrets, time, json, hashlib
from datetime import datetime, timezone
from contextlib import asynccontextmanager
from uuid import uuid4, UUID
from fastapi import FastAPI, HTTPException, Request, Header, Response
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict, Field
from authlib.oauth2.rfc7636 import create_s256_code_challenge
from accounts import name, email, ph, kdf, issue, redeem, password_ok, throttle, digest
from identity_keys import Signing, check


@asynccontextmanager
async def lifespan(app):
    app.state.keys = Signing()
    app.state.db = await asyncpg.create_pool(
        os.environ["IDENTITY_DSN"], min_size=1, max_size=8
    )
    try:
        yield
    finally:
        await app.state.db.close()


app = FastAPI(lifespan=lifespan, redirect_slashes=False)
base = "/api/v2/identity"


def db():
    return app.state.db


def keys():
    return app.state.keys


@app.exception_handler(RequestValidationError)
async def bad(r, e):
    return JSONResponse({"detail": "Invalid request"}, 422)


@app.middleware("http")
async def guard(r: Request, call):
    if r.url.scheme != "https":
        return Response(status_code=400)
    if r.method in {"POST", "PUT", "PATCH", "DELETE"}:
        size = r.headers.get("content-length", "")
        if r.method != "DELETE" and (
            not size.isdigit()
            or len(size) > 6
            or int(size) > 16384
            or "transfer-encoding" in r.headers
        ):
            return Response(status_code=413)
        if r.method == "DELETE" and "transfer-encoding" in r.headers:
            return Response(status_code=413)
        if r.headers.get("origin", keys().issuer) != keys().issuer:
            return Response(status_code=403)
        try:
            await throttle(db(), ("ip:" + r.client.host, 90))
        except HTTPException:
            return Response(status_code=429)
    resp = await call(r)
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


class Data(BaseModel):
    model_config = ConfigDict(extra="forbid", str_max_length=512)


class Address(Data):
    email: str


class Register(Address):
    username: str
    # Old clients may still send it. Never persist a pre-verification secret.
    password: str | None = Field(default=None, max_length=256, deprecated=True, exclude=True)


class Login(Data):
    login: str
    password: str


class Verify(Data):
    token: str


class Reset(Verify):
    new_password: str = Field(min_length=12, max_length=256)


class AdminGrant(BaseModel):
    operator_id: int = Field(gt=0)
    capability: str
    operation: str = Field(min_length=1, max_length=128)
    resource: str = Field(default="", max_length=256)
    params_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    approval_ref: str = Field(min_length=1, max_length=256)
    expires_in: int = Field(default=120, ge=1, le=300)
    confirmation_id: UUID


class AdminUserStatus(BaseModel):
    status: str = Field(pattern=r"^(ACTIVE|DISABLED)$")


class AdminRole(BaseModel):
    role: str = Field(pattern=r"^(Owner|Finance|Support|Viewer)$")
    operator_id: int = Field(gt=0)
    confirmation_id: UUID


class WebAuthnRequest(Data):
    operation: str = Field(min_length=1, max_length=128)
    resource: str = Field(default="", max_length=256)
    params_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class WebAuthnCredential(Data):
    challenge_id: UUID
    credential: dict


class WebAuthnRegistration(Data):
    confirmation_id: UUID | None = None


@app.get("/.well-known/jwks.json")
async def jwks():
    return keys().public()


@app.post("/register", status_code=202, deprecated=True)
@app.post(base + "/register", status_code=202)
async def register(data: Register):
    try:
        n, e = name(data.username), email(data.email)
    except ValueError:
        raise HTTPException(422)
    await throttle(db(), ("register:" + e, 5))
    async with db().acquire() as c, c.transaction():
        check(
            not await c.fetchval(
                "select exists(select from users where username_norm is null or email_norm is null)"
            ),
            503,
        )
        uid = await c.fetchval(
            """insert into users(username,email,username_norm,email_norm,registered_at) values($1,$2,$3,$4,now()) on conflict do nothing returning id""",
            data.username,
            data.email.strip(),
            n,
            e,
        )
        if uid:
            await issue(c, uid, "verify")
    return {"accepted": True}


@app.post(base + "/email/verify")
async def verify(data: Reset):
    pw = await kdf(ph.hash, data.new_password)
    async with db().acquire() as c:
        await redeem(c, data.token, "verify", pw)
    return {"verified": True}


@app.post(base + "/email/resend", status_code=202)
@app.post(base + "/password/reset-request", status_code=202)
async def resend(data: Address, request: Request):
    try:
        e = email(data.email)
    except ValueError:
        raise HTTPException(422)
    await throttle(db(), ("issue:" + e, 3))
    verify = request.url.path.endswith("resend")
    async with db().acquire() as c, c.transaction():
        uid = await c.fetchval(
            "select id from users where email_norm=$1 and status=$2 for update",
            e,
            "PENDING_EMAIL" if verify else "ACTIVE",
        )
        if uid:
            await issue(c, uid, "verify" if verify else "reset")
    return {"accepted": True}


@app.post(base + "/password/reset")
async def reset(data: Reset):
    pw = await kdf(ph.hash, data.new_password)
    async with db().acquire() as c:
        await redeem(c, data.token, "reset", pw)
    return {"reset": True}


@app.post(base + "/login")
async def login(data: Login, response: Response):
    try:
        by_email = "@" in data.login
        norm = email(data.login) if by_email else name(data.login)
    except ValueError:
        raise HTTPException(401, "BAD_CREDENTIALS")
    await throttle(db(), ("login:" + norm, 10))
    u = await db().fetchrow(
        "select * from users where "
        + ("email_norm" if by_email else "username_norm")
        + "=$1",
        norm,
    )
    if not u or u["status"] == "PENDING_EMAIL":
        await kdf(ph.hash, data.password)
        raise HTTPException(401, "BAD_CREDENTIALS")
    if not await password_ok(u["password"], data.password):
        raise HTTPException(401, "BAD_CREDENTIALS")
    check(u["status"] == "ACTIVE" and u["email_verified_at"], 403)
    new = (
        await kdf(ph.hash, data.password)
        if u["password"].startswith("$2")
        else u["password"]
    )
    sid = uuid4()
    cookie = secrets.token_urlsafe(32)
    async with db().acquire() as c, c.transaction():
        check(
            await c.fetchval(
                "update users set password=$1 where id=$2 and password=$3 and status='ACTIVE' returning id",
                new,
                u["id"],
                u["password"],
            ),
            401,
        )
        await c.execute(
            "insert into sessions(sid,uid,cookie_hash,expires) values($1,$2,$3,now()+interval '8 hours')",
            sid,
            u["id"],
            digest(cookie),
        )
    response.set_cookie(
        "__Host-identity",
        cookie,
        httponly=True,
        secure=True,
        samesite="lax",
        max_age=28800,
    )
    return {"authenticated": True}


def bearer(header):
    check(header.startswith("Bearer "), 401)
    return header[7:]


def admin_actor(header: str, scope: str):
    """Only a separately provisioned Control Center service token may administer.

    A normal user, e-commerce token or legacy HS256 token can never reach these
    endpoints.  The client policy and the RS256/JWKS verifier remain the source
    of authorization; this helper only narrows the already verified claim set.
    """
    a = keys().read(bearer(header), "identity-admin", "service", scope)
    # Keep the service principal separate from the human operator.  A service
    # token is only a transport identity and can never be used as assigned_by,
    # operator_id, or a WebAuthn/MFA confirmation.
    check(a.get("client_id") == "control-center" and a.get("sub") == "svc:control-center", 403)
    return {**a, "service_client_id": a["client_id"], "service_principal": a["sub"]}


def _webauthn_config():
    from urllib.parse import urlsplit

    origin = os.getenv("WEBAUTHN_ORIGIN") or keys().issuer
    rp_id = os.getenv("WEBAUTHN_RP_ID") or urlsplit(origin).hostname
    u = urlsplit(origin)
    check(u.scheme == "https" and u.hostname and rp_id, 503)
    check(rp_id == u.hostname or u.hostname.endswith("." + rp_id), 503)
    return origin, rp_id


async def _operator_session(request: Request):
    cookie = request.cookies.get("__Host-identity")
    check(cookie, 401)
    row = await db().fetchrow(
        """select s.sid,u.id,u.username,u.email
           from sessions s join users u on u.id=s.uid
          where s.cookie_hash=$1 and not s.revoked and s.expires>now() and u.status='ACTIVE'
            and exists(select 1 from identity_user_roles r
                       where r.uid=u.id and r.revoked_at is null and r.role in ('Owner','Finance'))""",
        digest(cookie),
    )
    check(row, 401)
    return row


def _preferred_admin_role(roles):
    """Select the role that must remain valid for this ceremony.

    Owner is preferred when both roles are present so a confirmation cannot
    survive revocation of the role under which it was issued merely because a
    different administrative role remains active.
    """
    names = {r["role"] if isinstance(r, dict) else r[0] for r in roles}
    if "Owner" in names:
        return "Owner"
    if "Finance" in names:
        return "Finance"
    return None


async def _live_admin_authority(c, session_id, operator_id, required_role=None):
    """Lock and validate all authority used by a step-up confirmation.

    The lock order (role, session, credential) matches role revocation's
    transaction order.  A concurrent logout, passkey revoke, or role revoke
    therefore either commits first and is observed here, or waits until this
    transaction commits and then invalidates the resulting grant.
    """
    roles = await c.fetch(
        """select role from identity_user_roles
           where uid=$1 and revoked_at is null and role in ('Owner','Finance')
           for update""",
        operator_id,
    )
    names = {r["role"] for r in roles}
    required_role = required_role or _preferred_admin_role(roles)
    check(required_role in names, 403)
    session = await c.fetchrow(
        """select s.sid from sessions s join users u on u.id=s.uid
           where s.sid=$1 and s.uid=$2 and not s.revoked and s.expires>now()
             and u.status='ACTIVE' for update""",
        session_id,
        operator_id,
    )
    check(session, 403)
    return required_role


def _bootstrap_secret(request: Request):
    """Read the out-of-band bootstrap secret without accepting a normal session."""
    configured = os.getenv("WEBAUTHN_BOOTSTRAP_TOKEN")
    presented = request.headers.get("x-identity-bootstrap", "")
    check(configured and presented and secrets.compare_digest(presented, configured), 403)
    try:
        uid = int(os.environ["WEBAUTHN_BOOTSTRAP_UID"])
    except (KeyError, ValueError):
        raise HTTPException(503, "bootstrap is not configured") from None
    check(uid > 0, 503)
    return hashlib.sha256(presented.encode()).digest(), uid


async def _consume_step_up(c, confirmation_id, operator_id, operation, resource, params_sha256):
    row = await c.fetchrow(
        """select * from identity_step_up_confirmations
           where confirmation_id=$1 for update""",
        confirmation_id,
    )
    check(
        row
        and row["uid"] == operator_id
        and row["operation"] == operation
        and row["resource"] == resource
        and row["params_sha256"] == params_sha256
        and row["consumed_at"] is None
        and row["expires_at"] > datetime.now(timezone.utc),
        403,
    )
    # A confirmation is unusable without every durable binding introduced by
    # the step-up ceremony.  This also rejects historical unbound rows.
    check(row["session_id"] and row["required_role"], 403)
    await _live_admin_authority(c, row["session_id"], operator_id, row["required_role"])
    credential = await c.fetchrow(
        """select credential_id from identity_webauthn_credentials
           where credential_id=$1 and uid=$2 and revoked_at is null
           for update""",
        row["credential_id"],
        operator_id,
    )
    check(credential, 403)
    await c.execute(
        "update identity_step_up_confirmations set consumed_at=now() where confirmation_id=$1",
        confirmation_id,
    )
    return row


async def _registration_options(request: Request, user, session_id, bootstrap_id=None):
    user = await _operator_session(request)
    origin, rp_id = _webauthn_config()
    from webauthn import generate_registration_options
    from webauthn.helpers import options_to_json_dict
    from webauthn.helpers.structs import AuthenticatorSelectionCriteria, UserVerificationRequirement, ResidentKeyRequirement

    challenge = secrets.token_bytes(32)
    cid = uuid4()
    options = generate_registration_options(
        rp_id=rp_id,
        rp_name="Personal AI Cloud Control Center",
        user_id=str(user["id"]).encode(),
        user_name=user["email"] or user["username"],
        user_display_name=user["username"],
        challenge=challenge,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
    )
    async with db().acquire() as c, c.transaction():
        await c.execute(
            """insert into identity_webauthn_challenges
               (challenge_id,uid,purpose,operation,resource,params_sha256,challenge,rp_id,origin,expires_at,session_id,bootstrap_id)
               values($1,$2,'registration','credential.register','',repeat('0',64),$3,$4,$5,now()+interval '5 minutes',$6,$7)""",
            cid, user["id"], challenge, rp_id, origin, session_id, bootstrap_id,
        )
    return {"challenge_id": str(cid), "options": options_to_json_dict(options)}


@app.post(base + "/admin/webauthn/bootstrap/options")
async def webauthn_bootstrap_options(request: Request):
    token_hash, uid = _bootstrap_secret(request)
    origin, rp_id = _webauthn_config()
    from webauthn import generate_registration_options
    from webauthn.helpers import options_to_json_dict
    from webauthn.helpers.structs import AuthenticatorSelectionCriteria, UserVerificationRequirement, ResidentKeyRequirement
    async with db().acquire() as c, c.transaction():
        user = await c.fetchrow("select id,username,email from users where id=$1 and status='ACTIVE' for update", uid)
        check(user, 404)
        # Bootstrap is only for an account with no credential history.  A
        # revoked key requires the separately controlled recovery procedure;
        # changing or replaying the bootstrap header cannot recreate access.
        check(not await c.fetchval("select exists(select 1 from identity_webauthn_credentials where uid=$1)", uid), 409)
        boot = await c.fetchrow(
            """insert into identity_webauthn_bootstrap(bootstrap_id,uid,token_hash,expires_at)
               values($1,$2,$3,now()+interval '10 minutes')
               on conflict(token_hash) do nothing
               returning bootstrap_id,used_at,expires_at""", uuid4(), uid, token_hash)
        # A bootstrap token gets exactly one ceremony.  A second options call
        # must not mint another challenge from the same pre-authorized token.
        check(boot, 409)
        check(boot["used_at"] is None and boot["expires_at"] > datetime.now(timezone.utc), 403)
        challenge, cid = secrets.token_bytes(32), uuid4()
        options = generate_registration_options(
            rp_id=rp_id, rp_name="Personal AI Cloud Control Center",
            user_id=str(uid).encode(), user_name=user["email"] or user["username"],
            user_display_name=user["username"], challenge=challenge,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
        )
        await c.execute(
            """insert into identity_webauthn_challenges
               (challenge_id,uid,purpose,operation,resource,params_sha256,challenge,rp_id,origin,expires_at,bootstrap_id)
               values($1,$2,'registration','credential.bootstrap','',repeat('0',64),$3,$4,$5,now()+interval '5 minutes',$6)""",
            cid, uid, challenge, rp_id, origin, boot["bootstrap_id"],
        )
    return {"challenge_id": str(cid), "options": options_to_json_dict(options)}


@app.post(base + "/admin/webauthn/register/options")
async def webauthn_register_options(data: WebAuthnRegistration, request: Request):
    user = await _operator_session(request)
    creds = await db().fetchval(
        "select count(*) from identity_webauthn_credentials where uid=$1 and revoked_at is null", user["id"]
    )
    # Ordinary sessions never bootstrap the first administrative credential.
    check(creds, 403)
    expected = hashlib.sha256(json.dumps({"uid": user["id"]}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    check(data.confirmation_id, 403)
    async with db().acquire() as c, c.transaction():
        await _consume_step_up(c, data.confirmation_id, user["id"], "credential.register", str(user["id"]), expected)
    return await _registration_options(request, user, user["sid"])


@app.post(base + "/admin/webauthn/register/verify")
async def webauthn_register_verify(data: WebAuthnCredential, request: Request):
    try:
        user = await _operator_session(request)
        session_id = user["sid"]
        bootstrap_hash = None
    except HTTPException:
        bootstrap_hash, uid = _bootstrap_secret(request)
        user = await db().fetchrow("select id,username,email from users where id=$1 and status='ACTIVE'", uid)
        check(user, 404)
        session_id = None
    origin, rp_id = _webauthn_config()
    from webauthn import verify_registration_response
    async with db().acquire() as c, c.transaction():
        row = await c.fetchrow(
            """select ch.* from identity_webauthn_challenges ch
               where challenge_id=$1 and uid=$2 and purpose='registration'
                 and ((session_id=$3 and bootstrap_id is null) or
                      (session_id is null and bootstrap_id in (select bootstrap_id from identity_webauthn_bootstrap where token_hash=$4)))
                 and (bootstrap_id is null or exists(
                      select 1 from identity_webauthn_bootstrap b
                       where b.bootstrap_id=ch.bootstrap_id and b.used_at is null and b.expires_at>now()))
                 for update""",
        data.challenge_id, user["id"], session_id, bootstrap_hash,
        )
        check(row and row["used_at"] is None and row["expires_at"] > datetime.now(timezone.utc), 403)
        try:
            verified = verify_registration_response(
                credential=data.credential,
                expected_challenge=bytes(row["challenge"]),
                expected_rp_id=rp_id,
                expected_origin=origin,
                require_user_presence=True,
                require_user_verification=True,
            )
        except Exception:
            raise HTTPException(400, "WebAuthn verification failed") from None
        consumed = await c.fetchrow(
            "update identity_webauthn_challenges set used_at=now() where challenge_id=$1 and used_at is null returning challenge_id",
            row["challenge_id"],
        )
        check(consumed, 403)
        if row["bootstrap_id"]:
            redeemed = await c.fetchrow(
                "update identity_webauthn_bootstrap set used_at=now() where bootstrap_id=$1 and used_at is null and expires_at>now() returning bootstrap_id",
                row["bootstrap_id"],
            )
            check(redeemed, 403)
        await c.execute(
            """insert into identity_webauthn_credentials
               (credential_id,uid,credential_public_key,sign_count,rp_id)
               values($1,$2,$3,$4,$5)""",
            verified.credential_id, user["id"], verified.credential_public_key, verified.sign_count, rp_id,
        )
    return {"registered": True}


@app.post(base + "/admin/step-up/options")
async def step_up_options(data: WebAuthnRequest, request: Request):
    user = await _operator_session(request)
    origin, rp_id = _webauthn_config()
    from webauthn import generate_authentication_options
    from webauthn.helpers import options_to_json_dict
    from webauthn.helpers.structs import PublicKeyCredentialDescriptor, PublicKeyCredentialType, UserVerificationRequirement
    roles = await db().fetch(
        """select role from identity_user_roles
           where uid=$1 and revoked_at is null and role in ('Owner','Finance')""",
        user["id"],
    )
    required_role = _preferred_admin_role(roles)
    check(required_role, 403)
    creds = await db().fetch("""select credential_id from identity_webauthn_credentials
                               where uid=$1 and rp_id=$2 and revoked_at is null""", user["id"], rp_id)
    check(creds, 403)
    challenge, cid = secrets.token_bytes(32), uuid4()
    options = generate_authentication_options(
        rp_id=rp_id,
        challenge=challenge,
        allow_credentials=[PublicKeyCredentialDescriptor(id=bytes(r["credential_id"]), type=PublicKeyCredentialType.PUBLIC_KEY) for r in creds],
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    async with db().acquire() as c, c.transaction():
        await c.execute(
            """insert into identity_webauthn_challenges
               (challenge_id,uid,purpose,operation,resource,params_sha256,challenge,rp_id,origin,session_id,required_role,expires_at)
               values($1,$2,'step_up',$3,$4,$5,$6,$7,$8,$9,$10,now()+interval '2 minutes')""",
            cid, user["id"], data.operation, data.resource, data.params_sha256, challenge, rp_id, origin, user["sid"], required_role,
        )
    return {"challenge_id": str(cid), "options": options_to_json_dict(options)}


@app.post(base + "/admin/step-up/verify")
async def step_up_verify(data: WebAuthnCredential, request: Request):
    user = await _operator_session(request)
    origin, rp_id = _webauthn_config()
    from webauthn import verify_authentication_response
    async with db().acquire() as c, c.transaction():
        cid = data.challenge_id
        row = await c.fetchrow(
            """select * from identity_webauthn_challenges
               where challenge_id=$1 and uid=$2 and purpose='step_up' and session_id=$3 for update""", cid, user["id"], user["sid"],
        )
        check(row and row["used_at"] is None and row["expires_at"] > datetime.now(timezone.utc), 403)
        await _live_admin_authority(c, user["sid"], user["id"], row["required_role"])
        cred = await c.fetchrow(
            """select * from identity_webauthn_credentials
               where credential_id=$1 and uid=$2 and rp_id=$3 and revoked_at is null for update""",
            __import__("webauthn").base64url_to_bytes(data.credential.get("rawId", "")), user["id"], rp_id,
        )
        check(cred, 403)
        try:
            verified = verify_authentication_response(
                credential=data.credential,
                expected_challenge=bytes(row["challenge"]),
                expected_rp_id=rp_id,
                expected_origin=origin,
                credential_public_key=bytes(cred["credential_public_key"]),
                credential_current_sign_count=cred["sign_count"],
                require_user_verification=True,
            )
        except Exception:
            raise HTTPException(400, "WebAuthn verification failed") from None
        await c.execute("update identity_webauthn_credentials set sign_count=$1 where credential_id=$2", verified.new_sign_count, cred["credential_id"])
        await c.execute("update identity_webauthn_challenges set used_at=now() where challenge_id=$1", cid)
        confirmation = uuid4()
        await c.execute(
            """insert into identity_step_up_confirmations
               (confirmation_id,uid,operation,resource,params_sha256,credential_id,session_id,required_role,expires_at)
               values($1,$2,$3,$4,$5,$6,$7,$8,now()+interval '2 minutes')""",
            confirmation, user["id"], row["operation"], row["resource"], row["params_sha256"], cred["credential_id"], user["sid"], row["required_role"],
        )
    return {"confirmation_id": str(confirmation), "expires_in": 120}


@app.delete(base + "/admin/webauthn/{credential_id}")
async def webauthn_revoke(credential_id: str, request: Request):
    user = await _operator_session(request)
    try:
        raw_id = __import__("webauthn").base64url_to_bytes(credential_id)
    except Exception:
        raise HTTPException(422, "invalid credential id") from None
    async with db().acquire() as c, c.transaction():
        row = await c.fetchrow(
            """update identity_webauthn_credentials set revoked_at=now()
               where credential_id=$1 and uid=$2 and revoked_at is null returning credential_id""",
            raw_id, user["id"],
        )
        check(row, 404)
        await c.execute(
            """insert into admin_audit(actor, action, subject_id, outcome, details)
               values($1,'webauthn.revoke',$2,'ALLOWED',$3)""",
            f"user:{user['id']}", user["id"], json.dumps({"credential_id": credential_id}),
        )
    return {"revoked": True}


ADMIN_CAPABILITIES = {"refunds:create", "refunds:reconcile", "tariffs:write", "users:write"}


@app.post(base + "/admin/grants")
async def admin_grant(data: AdminGrant, authorization: str = Header(default="")):
    actor = admin_actor(authorization, "identity:admin:grant")
    check(data.capability in ADMIN_CAPABILITIES and data.capability != "users:write", 422)
    # The service principal transports the request; only a durable WebAuthn
    # confirmation identifies the human operator and binds all parameters.
    async with db().acquire() as c, c.transaction():
        await _consume_step_up(
            c, data.confirmation_id, data.operator_id, data.operation, data.resource, data.params_sha256
        )
        roles = await c.fetch(
            """select r.role from users u join identity_user_roles r on r.uid=u.id
               where u.id=$1 and u.status='ACTIVE' and r.role in ('Owner','Finance') and r.revoked_at is null""",
            data.operator_id,
        )
        check(roles, 403)
        grant_id, token_jti = uuid4(), str(uuid4())
        await c.execute(
            """insert into admin_grants
               (grant_id,operator_id,token_jti,capability,operation,resource,params_sha256,approval_ref,expires_at)
               values($1,$2,$3,$4,$5,$6,$7,$8,now()+($9::text || ' seconds')::interval)""",
            grant_id, data.operator_id, token_jti, data.capability, data.operation,
            data.resource, data.params_sha256, str(data.confirmation_id), data.expires_in,
        )
        await c.execute(
            """insert into admin_audit(actor,action,grant_id,subject_id,outcome,details)
               values($1,'grant.issue',$2,$3,'ALLOWED',$4)""",
            actor["service_principal"], grant_id, data.operator_id,
            json.dumps({"service_client_id": actor["service_client_id"], "capability": data.capability}),
        )
        issued = keys().sign_admin_confirmed(
            operator_id=data.operator_id,
            client="control-center",
            aud="billing",
            scope=[data.capability],
            ttl=data.expires_in,
            grant_id=str(grant_id),
            token_jti=token_jti,
            confirmation_id=str(data.confirmation_id),
            operation=data.operation,
            resource=data.resource,
            params_sha256=data.params_sha256,
            roles=[r["role"] for r in roles],
        )
    return {"grant_id": str(grant_id), "operator_id": data.operator_id, **issued}


@app.post(base + "/admin/grants/{grant_id}/revoke")
async def admin_revoke(grant_id: UUID, authorization: str = Header(default="")):
    actor = admin_actor(authorization, "identity:admin:revoke")
    async with db().acquire() as c, c.transaction():
        row = await c.fetchrow("update admin_grants set revoked_at=now() where grant_id=$1 and revoked_at is null returning operator_id", grant_id)
        check(row, 404)
        await c.execute("insert into admin_audit(actor,action,grant_id,subject_id,outcome,details) values($1,'grant.revoke',$2,$3,'ALLOWED',$4)", actor["service_principal"], grant_id, row["operator_id"], json.dumps({"service_client_id": actor["service_client_id"]}))
    return {"revoked": str(grant_id)}


@app.get(base + "/admin/users")
async def admin_users(q: str = "", authorization: str = Header(default="")):
    admin_actor(authorization, "identity:admin:read")
    needle = q.strip().lower()
    rows = await db().fetch(
        "select id,username,email,status,registered_at,email_verified_at from users where ($1='' or username_norm like $2 or email_norm like $2) order by id limit 100",
        needle, "%" + needle + "%",
    )
    return {"items": [dict(r) for r in rows]}


@app.post(base + "/admin/users/{uid}/status")
async def admin_user_status(uid: int, data: AdminUserStatus, authorization: str = Header(default="")):
    actor = admin_actor(authorization, "identity:admin:users:write")
    async with db().acquire() as c, c.transaction():
        row = await c.fetchrow("update users set status=$1,updated_at=now() where id=$2 returning id,status", data.status, uid)
        check(row, 404)
        if data.status == "DISABLED":
            await c.execute("update sessions set revoked=true where uid=$1", uid)
        await c.execute("insert into admin_audit(actor,action,subject_id,outcome,details) values($1,'user.status',$2,'ALLOWED',$3)", actor["service_principal"], uid, json.dumps({"service_client_id": actor["service_client_id"], "status": data.status}))
    return dict(row)


@app.post(base + "/admin/users/{uid}/roles")
async def admin_role_assign(uid: int, data: AdminRole, authorization: str = Header(default="")):
    actor = admin_actor(authorization, "identity:admin:roles")
    async with db().acquire() as c, c.transaction():
        check(await c.fetchval("select exists(select 1 from users where id=$1 and status='ACTIVE')", uid), 404)
        params = hashlib.sha256(data.role.encode()).hexdigest()
        await _consume_step_up(c, data.confirmation_id, data.operator_id, "role.assign", str(uid), params)
        check(
            await c.fetchval(
                """select exists(select 1 from identity_user_roles where uid=$1 and role='Owner' and revoked_at is null)""",
                data.operator_id,
            ),
            403,
        )
        await c.execute(
            """insert into identity_user_roles(uid,role,assigned_by,revoked_at)
               values($1,$2,$3,null)
               on conflict(uid,role) do update set assigned_by=excluded.assigned_by,
                 assigned_at=now(),revoked_at=null""",
            uid, data.role, data.operator_id,
        )
        await c.execute(
            "insert into admin_audit(actor,action,subject_id,outcome,details) values($1,'role.assign',$2,'ALLOWED',$3)",
            actor["service_principal"], uid, json.dumps({"service_client_id": actor["service_client_id"], "operator_id": data.operator_id, "role": data.role}),
        )
    return {"uid": uid, "role": data.role, "revoked": False}


@app.delete(base + "/admin/users/{uid}/roles/{role}")
async def admin_role_revoke(uid: int, role: str, authorization: str = Header(default="")):
    actor = admin_actor(authorization, "identity:admin:roles")
    check(role in {"Owner", "Finance", "Support", "Viewer"}, 422)
    async with db().acquire() as c, c.transaction():
        row = await c.fetchrow(
            "update identity_user_roles set revoked_at=coalesce(revoked_at,now()) where uid=$1 and role=$2 returning uid",
            uid, role,
        )
        check(row, 404)
        # Existing administrative sessions must not retain a revoked role.
        await c.execute("update sessions set revoked=true where uid=$1", uid)
        # A Control Center service token may still be open in a browser.  Its
        # already-issued financial grants must be revoked in the same
        # transaction, so the role change takes effect immediately rather than
        # at the next login or grant expiry.
        await c.execute(
            "update admin_grants set revoked_at=coalesce(revoked_at,now()) where operator_id=$1 and revoked_at is null",
            uid,
        )
        await c.execute(
            "insert into admin_audit(actor,action,subject_id,outcome,details) values($1,'role.revoke',$2,'ALLOWED',$3)",
            actor["service_principal"], uid, json.dumps({"service_client_id": actor["service_client_id"], "role": role}),
        )
    return {"uid": uid, "role": role, "revoked": True}


@app.get(base + "/admin/audit")
async def admin_audit(authorization: str = Header(default="")):
    admin_actor(authorization, "identity:admin:read")
    rows = await db().fetch("select id,actor,action,grant_id,subject_id,outcome,details,created_at from admin_audit order by id desc limit 100")
    return {"items": [dict(r) for r in rows]}


@app.get(base + "/me")
async def me(authorization: str = Header(default="")):
    a = keys().read(bearer(authorization), "identity", "user", "identity:me:read")
    u = await db().fetchrow(
        """select id,username,email,status,true verified from users join sessions on uid=id where id=$1 and sid=$2 and not revoked and expires>now() and status='ACTIVE'""",
        int(a["sub"]),
        UUID(a["sid"]),
    )
    check(u, 401)
    return dict(u)


@app.get(base + "/users/{uid}/contact")
async def contact(uid: int, authorization: str = Header(default="")):
    a = keys().read(
        bearer(authorization), "identity", "service", "identity:contact:read"
    )
    check(a["sub"] == "svc:notification" and a["client_id"] == "notification", 403)
    async with db().acquire() as c, c.transaction():
        e = await c.fetchval(
            "select email from users where id=$1 and status='ACTIVE' and email_verified_at is not null",
            uid,
        )
        check(e, 404)
        await c.execute(
            "insert into audit(client,uid,purpose) values('notification',$1,'contact')",
            uid,
        )
        return {"email": e}


import re
from urllib.parse import urlencode, urlsplit
from fastapi.responses import HTMLResponse


@app.get("/login", response_class=HTMLResponse)
async def page():
    return HTMLResponse(
        """<!doctype html><meta charset=utf-8><title>Identity</title>
 <form method=post><label>Логин или почта <input required name=login autocomplete=username></label>
 <label>Пароль <input type=password required name=password autocomplete=current-password></label>
 <button>Войти</button></form><output></output>
 <script>document.forms[0].onsubmit=async e=>{e.preventDefault();
 const r=await fetch('/api/v2/identity/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(Object.fromEntries(new FormData(e.target)))});
 if(r.ok)location.replace('/oauth/authorize'+location.search);
 else document.querySelector('output').textContent=r.status===403?'Проверьте подтверждение почты':'Ошибка входа'}</script>""",
        headers={
            "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'"
        },
    )


@app.get("/oauth/authorize")
async def authorize(
    request: Request,
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    code_challenge_method: str,
    response_type: str,
):
    check(
        response_type == "code"
        and code_challenge_method == "S256"
        and re.fullmatch("[a-zA-Z0-9_-]{43}", code_challenge)
        and 16 <= len(state) <= 256
    )
    q = request.query_params
    check(len(q.multi_items()) == len(q) == 6)
    async with db().acquire() as c, c.transaction():
        rows = await c.fetch(
            "select policy from clients where client=$1 and expires>now() and not revoked",
            client_id,
        )
        check(
            rows
            and all(
                json.loads(r["policy"]).get("redirect") == redirect_uri for r in rows
            )
        )
        check(
            redirect_uri.startswith("https://")
            and not urlsplit(redirect_uri).fragment
            and "?" not in redirect_uri
        )
        sid = await c.fetchval(
            """update sessions set client=$2 where cookie_hash=$1 and (client is null or client=$2) and not revoked and expires>now()
   and exists(select from users where id=uid and status='ACTIVE') returning sid""",
            digest(request.cookies.get("__Host-identity", "")),
            client_id,
        )
        if not sid:
            return RedirectResponse("/login?" + urlencode(dict(q)), 303)
        code = secrets.token_urlsafe(32)
        await c.execute(
            "insert into grants(digest,sid,kind,expires,redirect,challenge) values($1,$2,'code',now()+interval '60 seconds',$3,$4)",
            digest(code),
            sid,
            redirect_uri,
            code_challenge,
        )
    return RedirectResponse(
        redirect_uri + "?" + urlencode(dict(code=code, state=state)), 303
    )


@app.post("/api/v2/identity/logout")
async def logout(request: Request, response: Response):
    check(request.headers.get("origin") == keys().issuer, 403)
    await db().execute(
        "update sessions set revoked=true where cookie_hash=$1",
        digest(request.cookies.get("__Host-identity", "")),
    )
    response.delete_cookie(
        "__Host-identity", secure=True, httponly=True, samesite="lax"
    )
    return {"ok": True}


EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS = "urn:ietf:params:oauth:token-type:access_token"


@app.post("/oauth/token")
async def token(request: Request):
    check(
        request.headers.get("content-type", "").split(";")[0]
        == "application/x-www-form-urlencoded"
    )
    f = await request.form()
    check(len(f.multi_items()) == len(f))
    client = f.get("client_id", "")
    grant = f.get("grant_type")
    check(client and len(f.get("client_secret", "")) >= 32, 401)
    async with db().acquire() as c, c.transaction():
        config = await c.fetchval(
            "select policy from clients where client=$1 and secret_hash=$2 and not revoked and expires>now() for share",
            client,
            digest(f["client_secret"]),
        )
        check(config, 401)
        policy = json.loads(config)
        aud = f.get("audience", "")
        scope = set(f.get("scope", "").split())
        if grant == "client_credentials":
            check(scope and scope <= set(policy.get("machine", {}).get(aud, [])), 403)
            return keys().sign(
                "service",
                "svc:" + client,
                client,
                aud,
                scope,
                120,
                products=policy.get("products", []),
            )
        if grant == EXCHANGE:
            check(
                client == "e-commerce"
                and aud == "billing"
                and f.get("subject_token_type") == ACCESS
                and not set(f)
                - {
                    "client_id",
                    "client_secret",
                    "grant_type",
                    "audience",
                    "scope",
                    "subject_token_type",
                    "subject_token",
                },
                403,
            )
            a = keys().read(f.get("subject_token", ""), "e-commerce", "user", scope)
            check(
                a["client_id"] == client
                and scope
                and scope <= set(policy.get("exchange", [])) & set(a["scope"].split()),
                403,
            )
            check(
                await c.fetchval(
                    """select true from sessions join users on id=uid where sid=$1 and uid=$2 and client=$3 and not revoked and status='ACTIVE' and expires>now()""",
                    UUID(a["sid"]),
                    int(a["sub"]),
                    client,
                ),
                401,
            )
            return keys().sign(
                "delegated_user",
                a["sub"],
                client,
                aud,
                scope,
                min(120, a["exp"] - int(time.time())),
                act={"sub": "svc:" + client},
                sid=a["sid"],
                products=policy.get("products", []),
            )
        check(
            grant in ("authorization_code", "refresh_token") and policy.get("redirect")
        )
        kind = "code" if grant == "authorization_code" else "refresh"
        d = digest(f.get("code" if kind == "code" else "refresh_token", ""))
        row = await c.fetchrow(
            """select g.*,s.uid from grants g join sessions s using(sid) join users u on u.id=s.uid
  where digest=$1 and kind=$2 and s.client=$3 and not s.revoked and u.status='ACTIVE' and u.email_verified_at is not null and s.expires>now() and g.expires>now() for update of s,g""",
            d,
            kind,
            client,
        )
        check(row, 401)
        sid = row["sid"]
        if row["used"]:
            if kind == "refresh":
                await c.execute("update sessions set revoked=true where sid=$1", sid)
            return JSONResponse({"error": "invalid_grant"}, 400)
        if kind == "code":
            verifier = f.get("code_verifier", "")
            check(
                f.get("redirect_uri") == row["redirect"] == policy["redirect"]
                and re.fullmatch("[a-zA-Z0-9._~-]{43,128}", verifier)
                and secrets.compare_digest(
                    create_s256_code_challenge(verifier), row["challenge"]
                )
            )
        await c.execute("update grants set used=true where digest=$1", d)
        data = keys().sign(
            "user",
            row["uid"],
            client,
            policy["aud"],
            policy["user"],
            sid=str(sid),
            products=policy.get("products", []),
            # OAuth client policy can only constrain roles.  Effective roles
            # are durable assignments bound to this immutable user id.
            roles=sorted(
                {
                    r["role"]
                    for r in await c.fetch(
                        "select role from identity_user_roles where uid=$1 and revoked_at is null",
                        row["uid"],
                    )
                }
                & set(policy.get("roles", []))
            ),
        )
        if policy.get("refresh"):
            raw = secrets.token_urlsafe(32)
            await c.execute(
                "insert into grants(digest,sid,kind,expires) values($1,$2,'refresh',now()+interval '8 hours')",
                digest(raw),
                sid,
            )
            data["refresh_token"] = raw
        return data


@app.get("/confirm/{purpose}", response_class=HTMLResponse)
async def confirm_page(purpose: str):
    check(purpose in ("verify", "reset"), 404)
    return HTMLResponse(
        """<!doctype html><meta charset=utf-8><title>Подтверждение</title>
 <form method=post><label>Установите пароль <input type=password required minlength=12 maxlength=256 autocomplete=new-password></label>
 <button>Подтвердить</button></form><output></output>
 <script>
 const t=location.hash.slice(1), reset=location.pathname.endsWith('/reset');
 history.replaceState(null,'',location.pathname);
 const form=document.forms[0], msg=document.querySelector('output');
 form.onsubmit=async e=>{e.preventDefault();
 const r=await fetch('/api/v2/identity/'+(reset?'password/reset':'email/verify'),
 {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({token:t,new_password:form.elements[0].value})});
 if(r.ok) form.remove();
 msg.textContent=r.ok?'Готово. Вернитесь в приложение для входа.':'Проверьте ссылку и срок действия.'}
 </script>""",
        headers={
            "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'"
        },
    )
