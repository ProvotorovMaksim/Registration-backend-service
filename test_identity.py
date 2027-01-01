import os, asyncio, asyncpg, pytest
from cryptography.fernet import Fernet
from fastapi import HTTPException
from accounts import backfill, redeem, issue, password_ok, bcrypt

DSN = "postgresql://postgres@/identity_test?host=/var/run/postgresql"


def guard():
    assert (
        os.environ.get("BILLING_TEST") == "yes"
        and os.environ.get("IDENTITY_DSN") == DSN
    )


@pytest.fixture
async def pool(monkeypatch):
    guard()
    p = await asyncpg.create_pool(DSN, min_size=1, max_size=5)
    monkeypatch.setenv("DELIVERY_KEY", Fernet.generate_key().decode())
    await p.execute("truncate users,limits,clients,audit restart identity cascade")
    yield p
    await p.close()


@pytest.mark.asyncio
async def test_history(pool):
    async with pool.acquire() as c:
        await c.execute(
            "insert into users(username,email) values('abc','alpha@example.org'),('ABC','beta@example.org'),('a@b','bad')"
        )
        assert await backfill(c, True) == [1, 2, 3]
        assert not await c.fetchval("select count(username_norm) from users")
        await c.execute("delete from users where id>1")
        assert await backfill(c, True) == []
        assert (
            await c.fetchval(
                "select id from users where username_norm='abc' and email_verified_at is null"
            )
            == 1
        )
        await issue(c, 1, "verify")
        raw = (
            Fernet(os.environ["DELIVERY_KEY"])
            .decrypt(await c.fetchval("select ciphertext from challenges"))
            .decode()
        )

    import secrets
    from accounts import kdf, ph
    fresh = await kdf(ph.hash, secrets.token_urlsafe())

    async def verify():
        async with pool.acquire() as c:
            await redeem(c, raw, "verify", fresh)

    results = await asyncio.gather(verify(), verify(), return_exceptions=True)
    assert (
        results.count(None) == 1
        and sum(isinstance(e, HTTPException) for e in results) == 1
    )
    assert await pool.fetchval("select count(*) from identity_outbox") == 1
    hashed = bcrypt.hashpw(b"example", bcrypt.gensalt(4)).decode()
    assert await password_ok(hashed, "example")
    assert not await password_ok(hashed, "x" * 73)


async def test_http(pool, monkeypatch, tmp_path):
    import httpx, secrets, json, jwt
    from urllib.parse import urlsplit, parse_qs
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        PrivateFormat,
        NoEncryption,
    )
    import identity_api as api

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    file = tmp_path / "sign"
    file.write_bytes(
        key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    origin = "https://identity.test"
    for k, v in dict(
        SIGNING_FILE=str(file), SIGNING_KID="first", IDENTITY_ISSUER=origin
    ).items():
        monkeypatch.setenv(k, v)
    api.app.state.keys = api.Signing()
    assert set(api.app.state.keys.public()["keys"][0]) == {
        "alg",
        "kid",
        "kty",
        "n",
        "e",
        "use",
    }
    api.app.state.db = pool
    secret = secrets.token_urlsafe(32)
    auth = dict(client_id="e-commerce", client_secret=secret)
    callback = "https://shop.test/return"
    scope = "billing:orders:create"
    policy = dict(
        aud="e-commerce",
        user=[scope],
        redirect=callback,
        exchange=[scope],
        products=[1],
        refresh=True,
        roles=["Owner"],
        machine={"billing": ["billing:entitlements:read"]},
    )
    await pool.execute(
        "insert into clients values('e-commerce',$1,now()+interval '1 day',false,$2)",
        api.digest(secret),
        json.dumps(policy),
    )
    async with httpx.AsyncClient(
        base_url=origin, transport=httpx.ASGITransport(app=api.app), timeout=30
    ) as h:
        b = api.base
        reg = dict(
            username="Example",
            email="alpha@example.org",
            password=secrets.token_urlsafe(20),
        )
        assert (
            await h.post(b + "/register", json=dict(**reg, role="admin"))
        ).status_code == 422
        rs = await asyncio.gather(
            *(h.post(b + "/register", json=reg) for _ in range(2))
        )
        assert all(r.status_code == 202 and r.json() == {"accepted": True} for r in rs)
        assert await pool.fetchval("select count(*) from users") == 1

        final = secrets.token_urlsafe()

        async def login(label, pw=final):
            return (
                await h.post(b + "/login", json=dict(login=label, password=pw))
            ).status_code

        notification_secret = secrets.token_urlsafe(40)
        await pool.execute(
            "insert into clients values('notification',$1,now()+interval '1 hour',false,$2)",
            api.digest(notification_secret),
            json.dumps({"machine": {"identity": ["identity:contact:read"]}}),
        )
        machine = dict(client_id="notification", client_secret=notification_secret,
                       grant_type="client_credentials", audience="identity",
                       scope="identity:contact:read")
        grant_response = await h.post("/oauth/token", data=machine)
        assert grant_response.status_code == 200
        contact_headers = {"Authorization": "Bearer " + grant_response.json()["access_token"]}
        contact = b + "/users/1/contact"
        assert (await h.get(contact, headers=contact_headers)).status_code == 404
        assert await pool.fetchval("select count(*) from audit") == 0
        assert (await h.post("/oauth/token", data={**machine, "audience": "billing"})).status_code == 403
        assert await login("example", reg["password"]) == 401
        assert await login("example", "wrong") == 401

        async def raw():
            return (
                Fernet(os.environ["DELIVERY_KEY"])
                .decrypt(
                    await pool.fetchval(
                        "select ciphertext from challenges where used_at is null"
                    )
                )
                .decode()
            )

        t = await raw()
        assert (await h.post(b + "/email/verify", json={"token": t, "new_password": final})).status_code == 200
        assert (await h.get(contact, headers=contact_headers)).json() == {"email": reg["email"]}
        assert await pool.fetchval("select count(*) from audit where client='notification' and uid=1 and purpose='contact'") == 1
        other = api.keys().sign("service", "svc:other", "other", "identity", ["identity:contact:read"])
        assert (await h.get(contact, headers={"Authorization": "Bearer " + other["access_token"]})).status_code == 403
        assert await pool.fetchval("select count(*) from audit") == 1
        assert await login("ALPHA@example.org") == 200 and await login("example") == 200
        v = secrets.token_urlsafe(40)
        q = dict(
            response_type="code",
            client_id="e-commerce",
            redirect_uri=callback,
            state=secrets.token_urlsafe(),
            code_challenge_method="S256",
            code_challenge=api.create_s256_code_challenge(v),
        )
        assert (
            await h.get(
                "/oauth/authorize", params={**q, "redirect_uri": callback + "/"}
            )
        ).status_code == 400
        r = await h.get("/oauth/authorize", params=q)
        assert r.status_code == 303
        code = parse_qs(urlsplit(r.headers["location"]).query)["code"][0]

        async def tok(**kw):
            return await h.post("/oauth/token", data={**auth, **kw})

        grant = dict(
            grant_type="authorization_code",
            code=code,
            redirect_uri=callback,
            code_verifier=v,
        )
        assert (await tok(**{**grant, "code_verifier": "a" * 50})).status_code == 400
        a = (await tok(**grant)).json()
        assert (await tok(**grant)).status_code == 400
        exchange = dict(
            grant_type=api.EXCHANGE,
            subject_token=a["access_token"],
            subject_token_type=api.ACCESS,
            audience="billing",
            scope=scope,
        )
        assert (await tok(**exchange, sub="2")).status_code == 403
        d = (await tok(**exchange)).json()
        claims = jwt.decode(
            d["access_token"],
            key.public_key(),
            algorithms=["RS256"],
            audience="billing",
            issuer=origin,
        )
        assert claims["sub"] == "1" and claims["act"] == {"sub": "svc:e-commerce"}
        assert "roles" not in claims
        m = dict(
            grant_type="client_credentials",
            audience="billing",
            scope="billing:entitlements:read",
        )
        assert (await tok(**m)).status_code == 200
        assert (await tok(**{**m, "scope": "admin"})).status_code == 403
        assert (await tok(**m, client_secret="x" * 40)).status_code == 401
        r = await asyncio.gather(
            *(
                tok(grant_type="refresh_token", refresh_token=a["refresh_token"])
                for _ in range(2)
            )
        )
        assert sorted(x.status_code for x in r) == [200, 400]
        assert (await tok(**exchange)).status_code == 401
        assert (
            await h.post(b + "/password/reset-request", json=dict(email=reg["email"]))
        ).status_code == 202
        assert (
            await h.post(
                b + "/password/reset",
                json=dict(token=await raw(), new_password=secrets.token_urlsafe()),
            )
        ).status_code == 200
        assert await login("example") == 401


async def test_delivery(pool, monkeypatch):
    import delivery, httpx, ssl, re
    import identity_api as api
    from types import SimpleNamespace

    origin = "https://identity.test"
    api.app.state.db = pool
    api.app.state.keys = SimpleNamespace(issuer=origin)
    monkeypatch.setenv("IDENTITY_ISSUER", origin)
    async with httpx.AsyncClient(
        base_url=origin, transport=httpx.ASGITransport(app=api.app)
    ) as h:
        import secrets

        address = secrets.token_hex(8) + "@example.org"
        assert (
            await h.post(
                api.base + "/register",
                json=dict(
                    username="mailtest", email=address
                ),
            )
        ).status_code == 202
        assert await delivery.once(pool)
        assert not await delivery.once(pool)
        assert await pool.fetchval(
            "select ciphertext is null and delivery_state='SENT' from challenges"
        )
        async with httpx.AsyncClient(
            base_url="https://mailpit:8025/api/v1/",
            verify=ssl.create_default_context(cafile="/mail-ca"),
            trust_env=False,
            timeout=30,
        ) as inbox:
            messages = (await inbox.get("messages")).json()["messages"]
            mid = next(m["ID"] for m in messages if m["To"][0]["Address"] == address)
            body = (await inbox.get("message/" + mid)).json()["Text"]
            match = re.search(r"/confirm/verify#([a-zA-Z0-9_-]+)", body)
            if not match:
                pytest.fail("Missing confirmation")
            assert (await h.get("/confirm/verify")).status_code == 200
            assert not await pool.fetchval("select email_verified_at from users")
            for expected in [200, 400]:
                result = await h.post(
                    api.base + "/email/verify", json={"token": match.group(1), "new_password": secrets.token_urlsafe()}
                )
                assert result.status_code == expected
            assert await pool.fetchval("select count(*) from identity_outbox") == 1
            await inbox.delete("messages/" + mid)


async def test_mailbox_owner_sets_credentials(pool, monkeypatch):
    import httpx, secrets
    from types import SimpleNamespace
    import identity_api as api

    origin = "https://identity.test"
    monkeypatch.setattr(api.app.state, "db", pool, raising=False)
    monkeypatch.setattr(api.app.state, "keys", SimpleNamespace(issuer=origin), raising=False)
    b = api.base
    initial, final = secrets.token_urlsafe(), secrets.token_urlsafe()
    data = dict(username="Example", email="owner@example.org", password=initial)
    async with httpx.AsyncClient(
        base_url=origin, transport=httpx.ASGITransport(app=api.app)
    ) as h:
        assert (await h.post("/register", json=data)).status_code == 202
        row = await pool.fetchrow("select id,password from users")
        assert row["password"] is None
        assert not await password_ok(row["password"], initial)
        # Simulate an existing pending account from before this change.
        await pool.execute("update users set password=$1", await api.kdf(api.ph.hash, initial))
        token = Fernet(os.environ["DELIVERY_KEY"]).decrypt(
            await pool.fetchval("select ciphertext from challenges")
        ).decode()
        url = b + "/email/verify"
        assert (await h.post(b + "/email/resend", json={"email": data["email"]})).status_code == 202
        assert (await h.post(url, json=dict(token=token, new_password=initial))).status_code == 400
        token = Fernet(os.environ["DELIVERY_KEY"]).decrypt(
            await pool.fetchval("select ciphertext from challenges")
        ).decode()
        for body in [dict(token=token), dict(token=token, new_password="short")]:
            assert (await h.post(url, json=body)).status_code == 422
        assert await pool.fetchval("select status from users") == "PENDING_EMAIL"
        assert not await pool.fetchval("select count(*) from identity_outbox")
        assert (await h.post(url, json=dict(token=token, new_password=final))).status_code == 200
        assert (await h.post(url, json=dict(token=token, new_password=initial))).status_code == 400
        assert await pool.fetchval("select uid from identity_outbox") == row["id"]
        assert (await h.post(b + "/register", json=data)).status_code == 202
        assert await pool.fetchval("select count(*) from users") == 1
        assert await pool.fetchval("select count(*) from challenges where used_at is null") == 0
        for label in ("example", "OWNER@example.org"):
            for pw, status in [(initial, 401), (final, 200)]:
                r = await h.post(b + "/login", json=dict(login=label, password=pw))
                assert r.status_code == status
