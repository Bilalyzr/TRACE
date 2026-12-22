"""Run ephemeral PostgreSQL and Valkey failover drills on an internal Docker network."""

import os
import secrets
import shutil
import subprocess
import time
from contextlib import ExitStack

DOCKER = shutil.which("docker")
PG = "postgres:16-alpine"
VK = "valkey/valkey:8-alpine"


def docker(*args, stdin=None):
    if not DOCKER:
        raise RuntimeError("Docker required")
    out = subprocess.run([DOCKER, *args], input=stdin, text=True, capture_output=True, timeout=60)  # noqa: S603
    if out.returncode:
        raise RuntimeError(out.stderr.strip())
    return out.stdout.strip()


def wait(check, timeout=45):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            last = check()
            if last:
                return last
        except RuntimeError as exc:
            last = exc
        time.sleep(0.25)
    raise RuntimeError(f"Condition timed out: {last}")


class Lab:
    def __init__(self, stack):
        self.stack = stack
        self.name = "trace-b5-" + secrets.token_hex(6)
        self.network = docker("network", "create", "--internal", self.name)
        stack.callback(docker, "network", "rm", self.network)

    def start(self, alias, image, *args, options=()):
        cid = docker(
            "run",
            "--pull=never",
            "-d",
            "--network",
            self.network,
            "--network-alias",
            alias,
            "--label",
            "trace.b5=" + self.name,
            *options,
            image,
            *args,
        )
        self.stack.callback(docker, "rm", "-f", "-v", cid)
        return cid

    def ip(self, cid):
        return docker(
            "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", cid
        )


def postgres(lab):
    os.environ["POSTGRES_PASSWORD"] = "T" + secrets.token_hex(24)
    os.environ["PGPASSWORD"] = os.environ["POSTGRES_PASSWORD"]
    primary = lab.start("writer", PG, options=("-e", "POSTGRES_PASSWORD"))

    def sql(cid, stmt):
        return docker(
            "exec", cid, "psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-c", stmt
        )

    wait(lambda: sql(primary, "select 1") == "1")
    subnet = docker("network", "inspect", lab.network, "-f", "{{(index .IPAM.Config 0).Subnet}}")
    docker(
        "exec",
        "-i",
        "-u",
        "postgres",
        primary,
        "sh",
        "-c",
        'cat >> "$PGDATA/pg_hba.conf"',
        stdin=f"\nhost replication postgres {subnet} scram-sha-256\n",
    )
    sql(primary, "alter system set synchronous_standby_names='ANY 1 (*)'")
    sql(primary, "select pg_reload_conf()")
    # Only the two new, isolated standbys may connect to this writer.
    replicas = []
    for n in range(2):
        cid = lab.start(
            f"replica{n}",
            PG,
            "sh",
            "-ec",
            'pg_basebackup -h writer -U postgres -D "$PGDATA" -R -X stream; '
            'chmod 0700 "$PGDATA"; exec postgres -c synchronous_standby_names=',
            options=("-e", "PGPASSWORD", "--user", "postgres"),
        )
        replicas.append(cid)
    wait(
        lambda: (
            sql(primary, "select count(*) from pg_stat_replication where sync_state='quorum'")
            == "2"
        )
    )
    sql(
        primary,
        "create table accepted(id int primary key, state text); "
        "insert into accepted select i,'review' from generate_series(1,100) i",
    )
    # Choose the most advanced standby after fencing, then wait for WAL replay.
    start = time.monotonic()
    docker("kill", primary)
    winner = max(
        replicas,
        key=lambda c: int(sql(c, "select pg_wal_lsn_diff(pg_last_wal_receive_lsn(),'0/0')")),
    )
    wait(lambda: sql(winner, "select pg_last_wal_replay_lsn()>=pg_last_wal_receive_lsn()") == "t")
    sql(winner, "select pg_promote(true,20)")
    if sql(winner, "select count(*) from accepted where state='review'") != "100":
        raise RuntimeError("Lost acknowledged reviews")
    sql(winner, "insert into accepted values (101,'post-failover')")
    print(
        f"PostgreSQL: writer fenced, promoted and writable "
        f"in {time.monotonic() - start:.2f}s; 100/100 reviews retained",
        flush=True,
    )


def valkey(lab):
    leader = lab.start("cache", VK, "valkey-server", "--appendonly", "yes")
    address = lab.ip(leader)
    nodes = [
        lab.start(
            f"copy{i}", VK, "valkey-server", "--replicaof", address, "6379", "--appendonly", "yes"
        )
        for i in range(2)
    ]

    def cli(cid, *args, port="6379"):
        return docker("exec", cid, "valkey-cli", "--raw", "-p", port, *args)

    voters = []
    for n in range(3):
        config = f"""port 26379
sentinel monitor trace {address} 6379 2
sentinel down-after-milliseconds trace 2000
sentinel failover-timeout trace 10000
sentinel parallel-syncs trace 1
"""
        voters.append(
            lab.start(
                f"sentinel{n}",
                VK,
                "sh",
                "-ec",
                'printf "%s" "$CONF" >/tmp/sentinel.conf; '
                "exec valkey-server /tmp/sentinel.conf --sentinel",
                options=(
                    "-e",
                    "CONF=" + config,
                ),
            )
        )
    wait(lambda: all("master_link_status:up" in cli(node, "info", "replication") for node in nodes))
    wait(
        lambda: all(
            cli(v, "sentinel", "ckquorum", "trace", port="26379").startswith("OK 3") for v in voters
        )
    )
    cli(leader, "set", "marker", "accepted")
    wait(lambda: all(cli(node, "get", "marker") == "accepted" for node in nodes))
    targets = {lab.ip(c): c for c in nodes}
    start = time.monotonic()
    docker("kill", leader)

    def discover():
        hosts = {
            cli(v, "sentinel", "get-master-addr-by-name", "trace", port="26379").splitlines()[0]
            for v in voters
        }
        return targets.get(hosts.pop()) if len(hosts) == 1 else None

    new = wait(discover)
    wait(lambda: cli(new, "set", "post", "ok") == "OK")
    if cli(new, "get", "marker") != "accepted":
        raise RuntimeError("Missing marker")
    print(
        f"Valkey: 3 voters agreed on writable primary "
        f"in {time.monotonic() - start:.2f}s; marker retained",
        flush=True,
    )


if __name__ == "__main__":
    for drill in (postgres, valkey):
        with ExitStack() as stack:
            drill(Lab(stack))
