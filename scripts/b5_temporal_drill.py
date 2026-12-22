"""Exercise Temporal service replacement with a real pending workflow on disposable storage."""

import os
import secrets
import time
from contextlib import ExitStack

from b5_data_drill import PG, Lab, docker, wait

TEMPORAL = "temporalio/auto-setup:1.25.2"
CLIENT = """import asyncio,sys
from temporalio.client import Client
from temporalio import workflow
from temporalio.worker import Worker, UnsandboxedWorkflowRunner

@workflow.defn
class PendingReview:
    def __init__(self):
        self.phase="pending"
    @workflow.signal
    def verify(self):
        self.phase="confirmed"
    @workflow.query
    def state(self)->str:
        return self.phase
    @workflow.run
    async def run(self)->str:
        await workflow.wait_condition(lambda:self.phase=="confirmed")
        return self.phase

async def main():
    client=await Client.connect(sys.argv[1]+":7233")
    async with Worker(client,task_queue="b5",workflows=[PendingReview],
                      workflow_runner=UnsandboxedWorkflowRunner()):
        if sys.argv[2]=="start":
            handle=await client.start_workflow(PendingReview.run,id="b5-review",task_queue="b5")
            print(await handle.query(PendingReview.state))
        else:
            handle=client.get_workflow_handle("b5-review")
            if await handle.query(PendingReview.state)!="pending":
                raise RuntimeError("lost pending workflow")
            await handle.signal(PendingReview.verify)
            print(await handle.result())
asyncio.run(asyncio.wait_for(main(),50))
"""


def temporal(lab):
    os.environ["POSTGRES_PASSWORD"] = "T" + secrets.token_hex(24)
    os.environ["POSTGRES_PWD"] = os.environ["POSTGRES_PASSWORD"]
    db = lab.start("db", PG, options=("-e", "POSTGRES_PASSWORD"))
    wait(lambda: docker("exec", db, "pg_isready", "-U", "postgres"))
    options = (
        "-e",
        "DB=postgres12",
        "-e",
        "POSTGRES_SEEDS=db",
        "-e",
        "POSTGRES_USER=postgres",
        "-e",
        "POSTGRES_PWD",
        "-e",
        "DB_PORT=5432",
        "-e",
        "NUM_HISTORY_SHARDS=4",
    )

    def ready(node):
        return docker(
            "exec",
            node,
            "temporal",
            "operator",
            "namespace",
            "describe",
            "--address",
            lab.ip(node) + ":7233",
            "--namespace",
            "default",
        )

    first = lab.start("front1", TEMPORAL, options=options)
    wait(lambda: ready(first), 100)
    second = lab.start(
        "front2",
        TEMPORAL,
        options=(
            *options,
            "-e",
            "SKIP_SCHEMA_SETUP=true",
            "-e",
            "SKIP_DEFAULT_NAMESPACE_CREATION=true",
        ),
    )
    wait(lambda: ready(second), 100)
    runner = lab.start(
        "sdk",
        "trace-worker-core:latest",
        "600",
        options=(
            "--entrypoint",
            "sleep",
        ),
    )

    def run(host, step):
        return docker("exec", "-i", runner, "python", "-", host, step, stdin=CLIENT)

    if run("front1", "start") != "pending":
        raise RuntimeError("Missing pending decision")
    started = time.monotonic()
    docker("kill", first)
    if run("front2", "resume") != "confirmed":
        raise RuntimeError("Signal failed")
    print(
        f"Temporal: separate client resumed pending history and confirmed through survivor "
        f"in {time.monotonic() - started:.2f}s"
    )


if __name__ == "__main__":
    with ExitStack() as stack:
        temporal(Lab(stack))
