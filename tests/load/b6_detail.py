"""Internal-only Locust profile. Use scripts/b7_api_lab.py --latency."""

import itertools
import json
import math
import os

from locust import HttpUser, between, events, task

ids = os.environ["B6_IDS"].split(",")
sequence = itertools.count()
samples = {"en": [], "ta": []}


class Analyst(HttpUser):
    wait_time = between(0.5, 2)

    @task
    def detail(self):
        if self.host != "http://api:8000":
            raise RuntimeError("Only the isolated API is allowed")
        n = next(sequence)
        language = ("en", "ta")[n % 2]
        identifier = ids[(n // 2) % len(ids)]
        with self.client.get(
            "/v1/indicators/" + identifier,
            name="detail-" + language,
            headers={
                "Accept-Language": language,
                "Authorization": "Bearer " + os.environ["B6_TOKEN"],
            },
            catch_response=True,
            timeout=10,
            allow_redirects=False,
        ) as response:
            if response.status_code != 200:
                response.failure(f"HTTP {response.status_code}")
                return
            try:
                record = response.json()
                if record["indicator_id"] != identifier or not record["complaint_ids"]:
                    raise ValueError
            except (ValueError, TypeError, KeyError):
                response.failure("Invalid consolidated record")
                return
            samples[language].append(response.request_meta["response_time"])


@events.quitting.add_listener
def gate(environment, **kwargs):
    failed = bool(environment.stats.total.num_failures or environment.runner.exceptions)
    for language, values in samples.items():
        p95 = sorted(values)[math.ceil(0.95 * len(values)) - 1] if values else None
        print(
            json.dumps({"language": language, "successes": len(values), "p95_ms": p95}), flush=True
        )
        if len(values) < 100 or p95 is None or p95 >= 500:
            failed = True
    environment.process_exit_code = int(failed)
