import os, unicodedata, re, asyncio, hashlib, secrets, bcrypt
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError
from email_validator import validate_email
from cryptography.fernet import Fernet
from fastapi import HTTPException
from uuid import uuid4

ph = PasswordHasher(memory_cost=19456, time_cost=2, parallelism=1)
slots = asyncio.Semaphore(2)


def email(value):
    return validate_email(
        value.strip(), check_deliverability=False
    ).normalized.casefold()


def name(value):
    n = unicodedata.normalize("NFKC", value.strip()).casefold()
    if not re.fullmatch(r"[\w.-]{3,64}", n):
        raise ValueError()
    return n


def digest(value):
    return hashlib.sha256(value.encode()).digest()


async def backfill(c, apply=False):
    async with c.transaction():
        await c.execute("lock table users in share row exclusive mode")
        seen = {}
        issues = set()
        rows = []
        for u in await c.fetch("select id,email,username from users order by id"):
            try:
                a, b = name(u["username"] or ""), email(u["email"] or "")
            except ValueError:
                issues.add(u["id"])
                continue
            for k in [("u", a), ("e", b)]:
                if k in seen:
                    issues.update([seen[k], u["id"]])
                seen[k] = u["id"]
            rows.append((a, b, u["id"]))
        if apply and not issues:
            await c.executemany(
                "update users set username_norm=$1,email_norm=$2 where id=$3", rows
            )
        return sorted(issues)


async def kdf(fn, *args):
    async with slots:
        return await asyncio.to_thread(fn, *args)


async def password_ok(stored, pwd):
    if not stored:
        return False
    try:
        if stored.startswith("$2"):
            return len(pwd.encode()) <= 72 and await kdf(
                bcrypt.checkpw, pwd.encode(), stored.encode()
            )
        return await kdf(ph.verify, stored, pwd)
    except (ValueError, VerificationError, InvalidHashError):
        return False


async def throttle(pool, *keys):
    async with pool.acquire() as c:
        for key, limit in keys:
            hits = await c.fetchval(
                """insert into limits values($1,now()+interval '60 seconds',1)
    on conflict(bucket) do update set hits=case when limits.until_at<=now() then 1 else limits.hits+1 end,
    until_at=case when limits.until_at<=now() then excluded.until_at else limits.until_at end returning hits""",
                digest(key),
            )
            if hits > limit:
                raise HTTPException(429)


async def issue(c, uid, purpose):
    raw = secrets.token_urlsafe(32)
    encrypted = Fernet(os.environ["DELIVERY_KEY"]).encrypt(raw.encode())
    await c.execute(
        """insert into challenges(digest,uid,purpose,expires,ciphertext)
 values($1,$2,$3,now()+$4::int*interval '1 minute',$5)
 on conflict(uid,purpose) do update set digest=excluded.digest,expires=excluded.expires,used_at=null,delivery_state='NEW',claimed_at=null,ciphertext=excluded.ciphertext""",
        digest(raw),
        uid,
        purpose,
        30 if purpose == "verify" else 15,
        encrypted,
    )


async def redeem(c, raw, purpose, new_hash):
    if purpose not in ("verify", "reset") or not new_hash:
        raise HTTPException(400)
    async with c.transaction():
        uid = await c.fetchval(
            "select uid from challenges where digest=$1 and purpose=$2",
            digest(raw),
            purpose,
        )
        state = await c.fetchval("select status from users where id=$1 for update", uid)
        if state != ("PENDING_EMAIL" if purpose == "verify" else "ACTIVE"):
            raise HTTPException(400)
        ok = await c.fetchval(
            """update challenges set used_at=now(),ciphertext=null where digest=$1 and purpose=$2 and expires>clock_timestamp() and used_at is null returning uid""",
            digest(raw),
            purpose,
        )
        if ok != uid:
            raise HTTPException(400)
        # Replace even historical pending passwords. Consume the challenge,
        # rotate credentials and emit the activation in one transaction.
        await c.execute(
            "update users set password=$1,auth_version=auth_version+1,updated_at=now() where id=$2",
            new_hash,
            uid,
        )
        await c.execute("update sessions set revoked=true where uid=$1", uid)
        if purpose == "verify":
            await c.execute(
                "update users set status='ACTIVE',email_verified_at=now(),updated_at=now() where id=$1",
                uid,
            )
            await c.execute(
                "insert into identity_outbox(event_id,uid) values($1,$2)", uuid4(), uid
            )
