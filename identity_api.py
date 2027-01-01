import os, asyncpg, secrets, time, json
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
    if r.method == "POST":
        size = r.headers.get("content-length", "")
        if (
            not size.isdigit()
            or len(size) > 6
            or int(size) > 16384
            or "transfer-encoding" in r.headers
        ):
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


class AdminUserStatus(BaseModel):
    status: str = Field(pattern=r"^(ACTIVE|DISABLED)$")


class AdminRole(BaseModel):
    role: str = Field(pattern=r"^(Owner|Finance|Support|Viewer)$")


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
    check(a.get("client_id") == "control-center", 403)
    return a


ADMIN_CAPABILITIES = {"refunds:create", "refunds:reconcile", "tariffs:write", "users:write"}


@app.post(base + "/admin/grants")
async def admin_grant(data: AdminGrant, authorization: str = Header(default="")):
    actor = admin_actor(authorization, "identity:admin:grant")
    check(data.capability in ADMIN_CAPABILITIES and data.capability != "users:write", 422)
    # A service bearer is an authorization request, not an operator
    # confirmation.  Until a real MFA/step-up provider supplies a signed,
    # auditable confirmation, fail closed and never mint fake MFA claims.
    async with db().acquire() as c, c.transaction():
        await c.execute(
            "insert into admin_audit(actor,action,outcome,details) values($1,'grant.issue','DENIED',$2)",
            actor["sub"], json.dumps({"reason": "operator_confirmation_required", "capability": data.capability}),
        )
    raise HTTPException(403, "operator confirmation required")


@app.post(base + "/admin/grants/{grant_id}/revoke")
async def admin_revoke(grant_id: UUID, authorization: str = Header(default="")):
    actor = admin_actor(authorization, "identity:admin:revoke")
    async with db().acquire() as c, c.transaction():
        row = await c.fetchrow("update admin_grants set revoked_at=now() where grant_id=$1 and revoked_at is null returning operator_id", grant_id)
        check(row, 404)
        await c.execute("insert into admin_audit(actor,action,grant_id,subject_id,outcome) values($1,'grant.revoke',$2,$3,'ALLOWED')", actor["sub"], grant_id, row["operator_id"])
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
        await c.execute("insert into admin_audit(actor,action,subject_id,outcome,details) values($1,'user.status',$2,'ALLOWED',$3)", actor["sub"], uid, json.dumps({"status": data.status}))
    return dict(row)


@app.post(base + "/admin/users/{uid}/roles")
async def admin_role_assign(uid: int, data: AdminRole, authorization: str = Header(default="")):
    actor = admin_actor(authorization, "identity:admin:roles")
    async with db().acquire() as c, c.transaction():
        check(await c.fetchval("select exists(select 1 from users where id=$1 and status='ACTIVE')", uid), 404)
        await c.execute(
            """insert into identity_user_roles(uid,role,assigned_by,revoked_at)
               values($1,$2,$3,null)
               on conflict(uid,role) do update set assigned_by=excluded.assigned_by,
                 assigned_at=now(),revoked_at=null""",
            uid, data.role, int(actor["sub"]),
        )
        await c.execute(
            "insert into admin_audit(actor,action,subject_id,outcome,details) values($1,'role.assign',$2,'ALLOWED',$3)",
            actor["sub"], uid, json.dumps({"role": data.role}),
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
        await c.execute(
            "insert into admin_audit(actor,action,subject_id,outcome,details) values($1,'role.revoke',$2,'ALLOWED',$3)",
            actor["sub"], uid, json.dumps({"role": role}),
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
