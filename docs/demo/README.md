# TRACE live demo

For daily rehearsals use the [persistent launchers and manual guide](persistent/README.md) on **4197**. The instructions below are for the older disposable session on 4187.

Use only the synthetic CSV supplied here. Keep Docker Desktop and the background Python process running. The web app binds to [127.0.0.1:4187](http://127.0.0.1:4187/login). Use that exact host for the Keycloak callback. This session occupies the port used by the automated browser rehearsal.

1. Double-click **TRACE-logins.cmd** in File Explorer on the host, off the projector. It reads the current temporary passwords and calculates the matching six-digit codes locally. Use a fresh code every time Keycloak asks. The code changes every 30 seconds. Use separate browser profiles for separate roles. Multiple private windows of the same browser can share a session.
2. Sign in as **b7-analyst_north**. Open [Intake](http://127.0.0.1:4187/ingest), upload [TRACE-complaints.csv](TRACE-complaints.csv) unchanged, review the mapping and confirm once. Wait for all three cases in the [queue](http://127.0.0.1:4187/queue). SYN-002 is intentionally unavailable. Do not browse to the fixture URLs.
3. Before verification, inspect the blocked draft for the cluster-a case in [Notices](http://127.0.0.1:4187/notices). In the supervisor profile, sign in as **b7-supervisor**, select Tamil if desired, open SYN-001 and inspect the evidence, Section C and the shared payment link to SYN-003 in [Graph](http://127.0.0.1:4187/graph).
4. As supervisor, review the evidence, select the investment/trading scam classification and enter synthetic remarks. Submit verification. Return to the analyst profile, refresh Notices and select the cluster-a case. Complete the required draft fields and download the English DOCX and PDF. Use **b7-legal_reviewer** in a separate profile for independent review. Keep all documents in the lab. Do not send anything.
5. After drafting, run the following once in PowerShell to change the synthetic payment address and bring forward all enabled lab monitors. Wait for the next worker poll, refresh [Monitoring](http://127.0.0.1:4187/monitoring) and check for the change and reassessment.

```powershell
New-Item -ItemType File -Path "$HOME\AppData\Local\TRACE-Live\rotate"
```

6. Optional roles include **b7-auditor** for [Audit](http://127.0.0.1:4187/auditor) and **b7-config_admin** for [Configuration](http://127.0.0.1:4187/config). Avoid changing configuration during the walkthrough.

## Stop or repeat

Closing the browser does not stop the lab. When finished, close the private login window and use this PowerShell command to tear down the disposable lab, including its case data and temporary credentials.

```powershell
New-Item -ItemType File -Path "$HOME\AppData\Local\TRACE-Live\stop"
```

Wait until the session's `running` file disappears. To start fresh from the repository root, run `.\.venv\Scripts\python.exe -X utf8 -B -u scripts/live_demo.py` and leave that terminal open until you stop the session. Passwords change on each launch. Keep [the offline replay](../TRACE_DEMO.html) as a fallback.
