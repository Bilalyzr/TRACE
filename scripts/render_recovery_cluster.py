"""Render a new PGO recovery cluster without applying it or reusing the source repository."""

import argparse
import copy
import re
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

import yaml


def recovery_manifest(source, *, name, namespace, target, backup_prefix, read_secret, write_secret):
    original = source["metadata"]["name"]
    for value in (name, namespace, read_secret, write_secret):
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", value):
            raise ValueError("Use valid Kubernetes resource names")
    if name == original or read_secret == write_secret:
        raise ValueError("Recovery requires a new cluster name and separate repository credentials")
    moment = datetime.fromisoformat(target.replace("Z", "+00:00"))
    if moment.tzinfo is None:
        raise ValueError("Recovery target must include an explicit timezone")
    if moment > datetime.now(UTC):
        raise ValueError("Recovery target must be in the past")
    spec = copy.deepcopy(source["spec"])
    if spec.get("dataSource") or spec.get("standby", {}).get("enabled"):
        raise ValueError("Use the original primary cluster manifest")
    pg = spec["backups"]["pgbackrest"]
    repos = pg["repos"]
    if len(repos) != 1 or repos[0]["name"] != "repo1" or "s3" not in repos[0]:
        raise ValueError("Expected the TRACE S3 repo1 contract")
    old = PurePosixPath(pg["global"]["repo1-path"])
    new = PurePosixPath(backup_prefix)
    if (
        not old.is_absolute()
        or not new.is_absolute()
        or ".." in old.parts
        or ".." in new.parts
        or new == old
        or new in old.parents
        or old in new.parents
    ):
        raise ValueError("Recovery backup prefix must be independent from the original")
    restore_repo = copy.deepcopy(repos[0])
    restore_repo.pop("schedules", None)
    spec["dataSource"] = {
        "pgbackrest": {
            "stanza": "db",
            "repo": restore_repo,
            "global": copy.deepcopy(pg["global"]),
            "configuration": [{"secret": {"name": read_secret}}],
            "options": ["--type=time", "--target=" + moment.astimezone(UTC).isoformat(sep=" ")],
        }
    }
    pg["configuration"] = [{"secret": {"name": write_secret}}]
    pg["global"]["repo1-path"] = str(new)
    # Correct the state-zone anti-affinity selector for the newly named cluster.
    for instance in spec["instances"]:
        anti = instance.get("affinity", {}).get("podAntiAffinity", {})
        for term in anti.get("requiredDuringSchedulingIgnoredDuringExecution", []):
            labels = term.get("labelSelector", {}).get("matchLabels", {})
            cluster_label = "postgres-operator.crunchydata.com/cluster"
            if labels.get(cluster_label) == original:
                labels[cluster_label] = name
    return {
        "apiVersion": source["apiVersion"],
        "kind": "PostgresCluster",
        "metadata": {"name": name, "namespace": namespace},
        "spec": spec,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Original rendered PostgresCluster YAML")
    for option in ("name", "namespace", "target", "backup-prefix", "read-secret", "write-secret"):
        parser.add_argument("--" + option, required=True)
    args = parser.parse_args()
    documents = list(yaml.safe_load_all(args.source.read_text(encoding="utf-8")))
    clusters = [
        doc for doc in documents if isinstance(doc, dict) and doc.get("kind") == "PostgresCluster"
    ]
    if len(clusters) != 1:
        parser.error("Expected exactly one source PostgresCluster")
    result = recovery_manifest(
        clusters[0],
        name=args.name,
        namespace=args.namespace,
        target=args.target,
        backup_prefix=args.backup_prefix,
        read_secret=args.read_secret,
        write_secret=args.write_secret,
    )
    print(yaml.safe_dump(result, sort_keys=False), end="")


if __name__ == "__main__":
    main()
