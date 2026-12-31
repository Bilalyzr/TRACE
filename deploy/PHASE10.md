# TRACE deployment contract

## B1–B3 acceptance entry points

Use the [working-tree validation record](../docs/phase10_b1_b3.md) for tested versions, outstanding external inputs and instructions. The commands below assume that the site has already completed these prerequisites.

- Use distinct district and state contexts. Run `bash scripts/validate_mirror.sh /secure/provider-mirror` from a clean runner with staged collections. For cluster validation run `bash scripts/accept_deployment.sh` under the protected acceptance runner configuration.
- Set the node label `trace.runsc=verified` only after a successful local containerd runsc probe. Use dedicated tainted enclave nodes in state. Single-host district Kubernetes must leave its shared node untainted. Verify the resolver pods carry `k8s-app=kube-dns`. Pre-provision COLLECT_REQUEST, COLLECT_RESULT, ENRICH_REQUEST and ENRICH_RESULT streams as broker administrator before deploying workers. Enclave workers no longer create streams.
- Compose now confines Scam Range behind the proxy and separates enclave and core local evidence volumes. Supply `TRACE_ENCLAVE_ED25519_PRIVATE_KEY_HEX` and `TRACE_CORE_TRUSTED_PUBLIC_KEYS_HEX` through the dedicated lab environment. Local volumes support isolated tests only. Use versioned RGW with separate principals for the end-to-end evidence workflow.
- For each model provide the approved source in name, revision (40 lowercase hex characters), license, tokenizer, weight_format, reviewer and weights_sha256. Include assets/ca.pem, assets/clamav signature databases and assets/operator-images.txt with one additional rendered image name per line. Set TARGET_ARCH to the Linux target architecture. Image tags must resolve to the locked digest in the same repository. Use `bash scripts/verify_offline_bundle.sh /exports/trace.tar /secure/new-directory` with COSIGN_PUBLIC_KEY set before importing anything.

Use this package for integration testing before promotion. No production acceptance or recovery measurements are recorded here. Never reuse the Compose development passwords, signing material, test users or model mocks.

## Durable dispatch

Follow the [B6 migration, signer and storage requirements](../docs/phase10_b6.md) before starting the workers.

## Topology and prerequisites

Install the umbrella chart from `deploy/helm/trace`. Each of the four bundled charts consumes the parent workload helper and global settings. They are release modules, not standalone releases. Use separate clusters for district and state because namespace and RuntimeClass names are shared. Install a NetworkPolicy-enforcing CNI with service translation tested, Metrics Server, Traefik in namespace traefik, and the Crunchy PostgreSQL Operator in postgres-operator before sync. Label enclave nodes `trace.zone=enclave`, taint them `trace.zone=enclave:NoSchedule`, configure the containerd runsc handler on each and test RuntimeClass scheduling. Docker runsc registration alone does not configure containerd. Schedule no core workload on DMZ nodes. Use mTLS between workloads through a site-managed mesh, including the NATS service. Audit NetworkPolicy denies at the CNI.

Provide a production Temporal frontend and namespace, history and visibility persistence in the protected environment. The default address assumes an in-namespace service. Deploy a pgvector-capable PGO image compatible with its operator release. Prepare PVC classes, service DNS, CA bundles, internal registry, NVIDIA device plugin, and isolated encrypted backup storage. Configure the operator image registry mirrors and the node container runtime mirrors for every upstream image. Set RGW, Kubernetes API and offsite CIDRs to the actual destination addresses as observed by the CNI. Core has no generic internet route. Enclave workers can reach the broker, resolver, proxy, scanner and separate RGW storage endpoint. The only permitted application bridge into core is NATS. Configure the enclave RGW identity for versioned writes and metadata checks only, deny all deletes and set a unique prefix or dedicated bucket per site. Require pinned nonempty Ed25519 signer lists on both producers and consumers. Network rules cannot validate signatures.

**State** uses three database instances, multiple API and worker replicas, and GPU services. Provide nine schedulable GPU slots across three zones (six active and three reserve) with sufficient VRAM for each workload, labelled `trace.gpu=true`. Default language model is Qwen3-32B. Mount the read-only `trace-models` PVC with Qwen3-32B, Qwen3-14B, Qwen2.5-VL-7B-Instruct and bge-m3 directories. Confirm tokenizer and chat template compatibility, JSON schema guided requests and offline startup. Supply externally managed HA endpoints before install. Follow the [B5 recovery runbook](../docs/phase10_b5.md). After migration apply deploy/metrics.sql with a DBA session. Grant SELECT on the view only to a dedicated monitoring login. Set TRACE_METRICS_DSN in trace-otel to its TLS PostgreSQL connection string. The collector queries aggregate values once per minute. No capture latency sample appears until a capture is recorded.

**District** uses the district overlay for one replica, local volumes and no local GPU services. Supply accessible approved inference endpoints through private services named qwen, qwen-vl and tei, or enable the GPU group only if the host can schedule all three. Provide separate private RGW storage. Use the hardened Docker Compose MVP when no Kubernetes control plane is available. Compose remains a demo profile, with development defaults that must not be exposed.

## Provisioning

The AWS reference in `deploy/tofu` accepts region, azs, gpu_ami, gpu_instance_type, kms_key_arn, instance_profile, name and gpu_count. Use a reviewed GPU AMI, restricted IAM profile and an encrypted remote state backend with locking. The module creates private core and DMZ subnets, an edge route, EC2 GPU nodes and separate bridge, proxy, core, enclave and GPU security groups. Attach those groups to their corresponding interfaces. Place a managed explicit proxy in the edge subnet with an approved egress address. No default NAT from either private subnet. Restrict the proxy firewall to public destinations, excluding internal and metadata ranges. Provide private endpoints for administrative access, cluster control and approved storage. Provide three distinct ordered availability zones in azs. Provide redundant proxy paths in all three zones. It does not create EKS, IAM roles or a cluster join credential.

~~~bash
tofu -chdir=deploy/tofu init
tofu -chdir=deploy/tofu validate
tofu -chdir=deploy/tofu plan -var-file=/secure/site.tfvars -out=/secure/trace.plan
ansible-galaxy collection install -r deploy/ansible/requirements.yml
ansible-lint deploy/ansible/district.yml
ansible-playbook -i /secure/inventory deploy/ansible/district.yml --ask-vault-pass --check
~~~

Review the plan and host inventory before applying. No automatic apply or disk formatting at release time. The Debian-family play targets `district`. Set trace_ntp, trace_device (stable by-id path), trace_device_serial, trace_hostname, trace_assets, trace_runsc_sha256, trace_probe_image and vaulted trace_luks_secret. Stage runsc plus one inventory-host directory containing ca.pem, tls.crt and tls.key. Only authorize a physically verified empty dedicated disk with trace_authorize_blank_disk. KMS encryption covers provisioned EBS volumes. Apply the LUKS tasks separately on mapped GPU data disks before staging models. Verify the device serial and that there are no signatures, filesystem data, partitions, RAID or mounts. The play owns Docker daemon and chrony settings on dedicated hosts. Preinstall Docker dependencies for check mode. After reboot unlock the LUKS device and mount /var/lib/trace before starting TRACE. Bind case data volumes to the encrypted mount, verify with findmnt, and require synchronized time and a passing runsc probe. Keep key escrow outside the host.

## Secrets and storage

Precreate namespaces and source secrets through the approved secret controller. Do not commit secret values.

| Namespace | Secret or volume | Contract |
|---|---|---|
| trace-core | trace-api, trace-worker | TRACE_DATABASE_URL, TRACE_AUDIT_DATABASE_URL, TRACE_PII_ENCRYPTION_KEY, TRACE_NATS_URL, TRACE_VALKEY_URL, model and signing configuration, AWS credentials and CA trust |
| trace-core | trace-migration | Dedicated migration database credentials, TRACE_AUDIT_WRITER_PASSWORD and the grants to create extensions and the restricted writer |
| trace-core | trace-nats, trace-valkey | NATS_ADMIN_PASSWORD, NATS_CORE_PASSWORD, NATS_ENCLAVE_PASSWORD and VALKEY_PASSWORD respectively |
| trace-core | trace-keycloak, trace-tls | KC_HOSTNAME, KC_DB_URL, KC_DB_USERNAME, KC_DB_PASSWORD, bootstrap credentials and TLS SANs for the API and issuer |
| trace-core | trace-bao | bao.hcl, TLS materials and persistent storage configuration under /bao/data. Initialize and unseal separately |
| trace-core | trace-grafana, trace-langfuse | Grafana admin credentials and Langfuse v2 database URL, NEXTAUTH_URL, NEXTAUTH_SECRET, SALT and ENCRYPTION_KEY |
| trace-core | pgbackrest-s3, pgbackrest-rgw-readonly, restic-offsite | pgBackRest repo1 S3 key config, read-only repository mirror PVC, RESTIC_REPOSITORY, RESTIC_PASSWORD and offsite credentials |
| trace-enclave | trace-enclave | TRACE_NATS_URL using enclave_worker at nats.trace-core.svc:4222, TRACE_ENCLAVE_ED25519_PRIVATE_KEY_HEX, TRACE_CORE_TRUSTED_PUBLIC_KEYS_HEX, RGW credentials and CA trust |

Create the evidence bucket with Object Lock enabled at creation, versioning enabled and COMPLIANCE default retention. Check with `aws --endpoint-url "$RGW" s3api get-object-lock-configuration --bucket "$BUCKET"`. Run `python scripts/verify_rgw_lock.py` with a dedicated bucket ending in -acceptance. This creates a retained test version and attempts to delete only that version. Use an authorized test principal with version delete permissions to distinguish lock enforcement from a missing grant. Use a non-production bucket to confirm write, recorded version, legal hold, minimum retention and denied version deletion. RGW must support SHA-256 upload checksums. Store complete version URIs. The local store remains the default outside the Helm deployment. Do not change backend on existing evidence until a separately verified migration preserves manifest references. Preload current ClamAV signatures on its PVC and configure private renewal. Enclave network restrictions prevent general Internet access for direct enrichment clients. Route each approved provider via a dedicated guarded connector before production.

## Install and verify

~~~bash
bash scripts/validate_deployment.sh
helm template trace deploy/helm/trace -f /secure/state.yaml > /secure/review.yaml
helm upgrade --install trace deploy/helm/trace -n trace-system --create-namespace -f /secure/state.yaml --wait --wait-for-jobs --timeout 30m
~~~

For district place `-f deploy/helm/trace/district.yaml` before the private override. Do not mix imperative and Argo ownership. For GitOps configure the trace AppProject to allow only the approved Git URL, namespace pair, RuntimeClass and target clusters. Replace the internal Git URL and revision in `deploy/argocd/applications.yaml`, supply reviewed site values from Git and select only the matching Application. Run a diff before enabling automated sync. Check migration completion, secret projections, certificate chain, OPA denial, DNS and CNI isolation, worker registration, healthy replicas, backup and restore. Run [the drill](../docs/runbooks/phase10.md) and [demo](../docs/demo_script.md). Roll back through the previous reviewed Git revision. Never downgrade a live schema without tested data recovery.

## Disconnected release

Use a clean committed release with GNU tar, Python 3.12 and PyYAML, Helm 3, skopeo and cosign 2 on the connected signing host. Supply a separate trusted image public key and offline release signing pair via IMAGE_PUBLIC_KEY, COSIGN_KEY and COSIGN_PUBLIC_KEY. Keep private keys outside the input tree and deliver the verification key independently.

- Stage wheels/ including a fully pinned transitive wheelhouse for the target Python and platform, including boto3. Stage assets/ with NotoSansTamil fonts, licensed GeoLite2-City.mmdb and GeoLite2-ASN.mmdb, the approved razorpay/ifsc snapshot as ifsc.json, runsc, CA trust, operator manifests, signature databases and installation tools. Confirm redistribution rights and source release IDs.
- Stage weights/ID.tar for each approved model. Use deterministic tar archives with one top-level ID directory. The SHA-256 of each archive must match weights_sha256 in models/manifest.yaml. Update the reviewed inventory before packaging. Empty files, missing pins and checksum mismatches block publication.
- Prepare images.lock with one pair per line, rendered image name then signed registry/repository@sha256:digest. Include operator-injected sidecars, cluster add-ons, Temporal, Compose and base images as extra pairs. Review all digests independently. From input root run `find assets wheels weights images.lock -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS`. Review and protect this inventory. Run `bash scripts/build_offline_bundle.sh /secure/input /exports/trace.tar`. Preserve the detached signature separately. Repeat with the same commit, toolchain and input permissions and compare tar hashes.
- On the disconnected host set `COSIGN_PUBLIC_KEY=/trusted/release.pub` and `TARGET_ARCH` to the intended Linux target. Run `bash scripts/verify_offline_bundle.sh trace.tar /secure/new-directory` using a trusted copy of the scripts and Python 3.12. The verifier stages extraction privately and publishes the directory only after verifying the signature, both checksum inventories, image digests and architecture. Reject any failure. From the verified bundle, copy each `oci:images/DIGEST:release` with skopeo --all --preserve-digests to the approved internal mirror, using the digest hex without the prefix. Configure registry mirrors, unpack models on the protected PVC, install wheels with --no-index and install the fonts and datasets. Re-run the gate with external routes disconnected.
