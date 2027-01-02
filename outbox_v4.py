"""Publish confirmed identities only. No delivery secrets or contact fields."""

import asyncio, os, json
from uuid import uuid4
import asyncpg
from confluent_kafka import Producer

TOPIC = "identity.events.v1"


def envelope(row):
    return dict(
        event_type="identity.user.registered",
        event_id=str(row["event_id"]),
        schema_version=1,
        occurred_at=row["occurred_at"].isoformat(),
        correlation_id=str(row["event_id"]),
        aggregate_id=str(row["uid"]),
        data={"user_id": row["uid"]},
    )


def send(producer, event):
    ack = []
    producer.produce(
        TOPIC,
        key=event["aggregate_id"],
        value=json.dumps(event).encode(),
        on_delivery=lambda err, msg: ack.append(err is None),
    )
    return producer.flush(20) == 0 and ack == [True]


async def publish(pool, producer):
    lease = uuid4()
    row = await pool.fetchrow(
        """with next as (
 select event_id from identity_outbox where published_at is null and retry_at<=now() order by occurred_at limit 1 for update skip locked)
 update identity_outbox o set attempts=attempts+1,lease=$1,retry_at=now()+interval '60 seconds'
 from next where next.event_id=o.event_id returning o.*""",
        lease,
    )
    if row is None:
        return False
    try:
        ok = await asyncio.to_thread(send, producer, envelope(row))
    except Exception:
        ok = False
    await pool.execute(
        """update identity_outbox set lease=null,published_at=case when $1 then now() else null end,
 retry_at=now()+interval '10 seconds' where event_id=$2 and lease=$3 and retry_at>now()""",
        ok,
        row["event_id"],
        lease,
    )
    return True


async def main():
    if (
        os.environ.get("BILLING_TEST") != "yes"
        or os.environ["KAFKA_BOOTSTRAP_SERVERS"] != "kafka:9092"
    ):
        raise RuntimeError("Integration only")
    producer = Producer(
        {
            "bootstrap.servers": "kafka:9092",
            "acks": "all",
            "enable.idempotence": True,
            "delivery.timeout.ms": 15000,
        }
    )
    async with asyncpg.create_pool(
        os.environ["IDENTITY_DSN"], min_size=1, max_size=2
    ) as pool:
        while True:
            if not await publish(pool, producer):
                await asyncio.sleep(2)


if __name__ == "__main__":
    asyncio.run(main())
