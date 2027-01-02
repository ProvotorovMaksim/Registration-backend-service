"""Isolated test mail transport. No external SMTP setting."""

import asyncio, os, smtplib, ssl
from email.message import EmailMessage
from cryptography.fernet import Fernet
import asyncpg


def send(address, kind, raw):
    if (
        not address.lower().endswith("@example.org")
        or os.environ.get("BILLING_TEST") != "yes"
    ):
        raise ValueError("Synthetic recipients only")
    message = EmailMessage()
    message["From"] = "identity@example.org"
    message["To"] = address
    message["Subject"] = "Подтверждение почты" if kind == "verify" else "Смена пароля"
    message.set_content(
        "Откройте ссылку и подтвердите действие.\n"
        + os.environ["IDENTITY_ISSUER"]
        + "/confirm/"
        + kind
        + "#"
        + raw
    )
    with smtplib.SMTP("mailpit", 1025, timeout=25) as smtp:
        smtp.starttls(context=ssl.create_default_context(cafile="/mail-ca"))
        smtp.send_message(message)


async def once(pool):
    async with pool.acquire() as c:
        await c.execute(
            "update challenges set ciphertext=null,delivery_state='EXPIRED' where expires<=now() and ciphertext is not null"
        )
        await c.execute(
            "update challenges set delivery_state='UNKNOWN' where delivery_state='SENDING' and claimed_at<now()-interval '5 minutes'"
        )
        row = await c.fetchrow("""with pick as (select digest from challenges where used_at is null and expires>now() and delivery_state='NEW' order by expires limit 1 for update skip locked)
  update challenges ch set delivery_state='SENDING',claimed_at=now() from pick,users u where ch.digest=pick.digest and u.id=ch.uid returning ch.digest,ch.ciphertext,ch.purpose,u.email""")
        if not row:
            return False
        try:
            raw = Fernet(os.environ["DELIVERY_KEY"]).decrypt(row["ciphertext"]).decode()
            await asyncio.to_thread(send, row["email"], row["purpose"], raw)
        except Exception:
            await c.execute(
                "update challenges set delivery_state='UNKNOWN' where digest=$1",
                row["digest"],
            )
            return False
        await c.execute(
            "update challenges set delivery_state='SENT',ciphertext=null where digest=$1",
            row["digest"],
        )
        return True


async def worker():
    if os.environ.get("BILLING_TEST") != "yes":
        raise RuntimeError("Test only")
    async with asyncpg.create_pool(
        os.environ["IDENTITY_DSN"], min_size=1, max_size=2
    ) as pool:
        while True:
            if not await once(pool):
                await asyncio.sleep(2)


if __name__ == "__main__":
    asyncio.run(worker())
