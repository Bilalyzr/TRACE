"""Display the current private lab logins locally. No web server or network access."""

import hmac
import json
import sys
import time
from pathlib import Path


def code(secret, now):
    counter = (now // 30).to_bytes(8, "big")
    digest = hmac.digest(secret.encode(), counter, "sha1")
    offset = digest[-1] & 15
    value = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return f"{value % 1000000:06d}"


def persistent_accounts():
    users = json.loads((Path.home() / "AppData/Local/TRACE-Hackathon/identity.json").read_text())[
        "users"
    ]
    accounts = {}
    for user in users:
        creds = {c["type"]: c for c in user["credentials"]}
        accounts[user["username"].removeprefix("b7-")] = (
            creds["password"]["value"],
            json.loads(creds["otp"]["secretData"])["value"],
        )
    return accounts


def main():
    session = Path.home() / "AppData/Local/TRACE-Live"
    persistent = sys.argv[1:] == ["--hackathon"]
    if persistent:
        accounts = persistent_accounts()
    elif not (session / "ready").exists():
        raise SystemExit("No live demo ready.")
    else:
        accounts = json.loads((session / "accounts.json").read_text())
    port = 4197 if persistent else 4187
    print(f"PRIVATE   |   http://127.0.0.1:{port}/login   |   Keep off the projector")
    for role, (password, _) in accounts.items():
        print(f"b7-{role:16}  {password}")
    print("\nUse the matching code below. Wait for a new code before reauthentication.")
    while persistent or (session / "ready").exists():
        now = int(time.time())
        labels = {
            "analyst_north": "Analyst",
            "supervisor": "Sup",
            "legal_reviewer": "Legal",
            "auditor": "Audit",
            "config_admin": "Config",
        }
        codes = " ".join(f"{labels[role]} {code(pair[1], now)}" for role, pair in accounts.items())
        print(f"\r{30 - now % 30:2}s  {codes}", end="", flush=True)
        time.sleep(1)


if __name__ == "__main__":
    main()
