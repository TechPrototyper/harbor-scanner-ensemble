# Deploying on Kubernetes: what actually went wrong

The chart in this repository works. It works because three separate
deployments failed first, each for a reason that neither `helm lint` nor
`helm template` reports. If you write your own manifests, or adapt this
chart, these are the three you will meet.

Every one of them is now covered by a check in CI, so they cannot ship
again from this repository.

Since 0.3.0 the adapter container also refreshes the databases while it runs,
which asks three more things of the cluster: outbound connections, disk and
memory. They are in "What the database refresher asks of the cluster" below.

## 1. Two `HOME` entries in one container

**Symptom.** The HelmRelease fails at apply time. The API server rejects
the Deployment; nothing is rolled out and no pod is ever created, so
there are no logs to read.

**Cause.** Both engines need `HOME` pointed at a writable directory, and
the chart had a per-engine env helper for each. With `engines=grype,trivy`
both helpers fired and the adapter container got `HOME` twice.

**Why the usual tools miss it.** `helm lint` checks the chart, not the
object. `helm template` renders the duplicate happily. Only the API
server enforces the constraint that env names are unique per container.

**Fix.** Each container gets exactly one `HOME`, rendered once, pointing
at the writable volume. CI parses the rendered Deployment for *both*
engine configurations and fails on any duplicate env key in any container,
init containers included.

**Rule of thumb.** Before committing a chart change, run `helm template`
with the values your HelmRelease actually sets and read the object, not
the diff. A rendered manifest that a human never looks at is a manifest
the API server reviews for you, at release time.

## 2. The node had no CPU left to give

**Symptom.** The pod sits in `Pending`. `kubectl describe` says
`0/N nodes are available: Insufficient cpu`.

**Cause.** The target node was at 23949m of 24000m in CPU *requests*:
99.8% committed. Actual utilisation was low. Requests are a scheduling
reservation, not a measurement, and the scheduler only looks at the
reservation.

**Fix.** Keep the request small and the limit generous. The adapter is
idle between scans and the engines are short bursts; a big reservation
would claim capacity that is genuinely not needed, on a cluster where the
reservations are already the scarce resource. The chart defaults to a
request of `100m` CPU; on a cluster that is committed to the last
millicore, set `resources.requests.cpu` to `"0"`. That is not a trick to
sneak past the scheduler, it is an honest statement that the workload needs
no reserved capacity. Limits still apply.

**Rule of thumb.** On a cluster that schedules by request, check
`kubectl describe node` for *Allocated resources* before assuming a
Pending pod means the node is busy. Committed and used are different
numbers, and they can be far apart.

## 3. A read-only root filesystem has no `/tmp`

**Symptom.** The `grype-db` init container crashloops:

```
unable to create listing temp file: open /tmp/grype-db-listing977908185: read-only file system
```

Trivy fails the same way (reproduced with `aquasec/trivy:0.77.0` and a
read-only root filesystem):

```
failed to create temp dir: mkdir /tmp/trivy-2209989368: read-only file system
```

**Cause.** `readOnlyRootFilesystem: true` is right for this workload, and
both engines download a vulnerability database at startup. Both write a
temp file next to the download, and both take the location from `TMPDIR`,
falling back to `/tmp` — which is on the read-only root.

**Fix.** Every container sets `TMPDIR` to the same writable emptyDir it
uses for its database cache. CI asserts that `HOME` *and* `TMPDIR` are
set in every container, for every engine configuration. Since 0.3.0 this
matters for the adapter container too: the refresher runs the engines'
download commands there, between scans, and they write their temporary
files to `TMPDIR` exactly as they do in the init containers. The adapter's
`TMPDIR` points at the Grype volume; the Trivy download copies its archive
there and unpacks it into the Trivy volume (verified with a read-only root
filesystem, both volumes writable, as the chart deploys it).

**Rule of thumb.** `readOnlyRootFilesystem` plus a tool that downloads
anything means you owe it two settings, not one. The cache directory is
the obvious one and is usually documented. The temp directory is the one
that bites, because the tool never mentions it until it fails.

## What the database refresher asks of the cluster

Until 0.2.0 only the init containers fetched databases, so only they needed
outbound access, and the adapter container needed none beyond Harbor. Since
0.3.0 the **adapter container** downloads them every `config.dbRefreshInterval`
(six hours), with the same commands the init containers run.

**Outbound HTTPS from the adapter container.** Measured by running the image
behind a logging proxy, for a cold download, a refresh of both engines and a
scan:

| Host | When | For |
|---|---|---|
| `grype.anchore.io:443` | refresh | Grype's database listing and the database archive |
| `mirror.gcr.io:443` | refresh | Trivy's vulnerability database and Java index database (Trivy's first choice) |
| `ghcr.io:443`, `pkg-containers.githubusercontent.com:443` | refresh, only if `mirror.gcr.io` fails | the same two Trivy databases (Trivy's fallback, not exercised in our runs) |
| your Harbor (internal registry address) | scan | pulling the image |
| `check.trivy.dev:443` | scan | Trivy's version check; not needed, a scan does not depend on it (see below) |

The init containers need the same first three. If you run an egress policy,
allow them for the adapter container, or set `config.dbRefreshInterval: "0"`
to keep 0.2.0's behaviour (databases fetched at pod start only; restart the pod
to renew them, and note that Trivy then refuses a database older than
`config.dbMaxAge`). If the proxy of your cluster needs `HTTPS_PROXY`, set it on
the adapter container as well as on the init containers.

**Disk.** The databases are big, and the refresh needs room for the new one
next to the old: Grype installs the new database next to the current one and
swaps them. Measured on disk, December 2026:

| Volume | Steady state | During a refresh |
|---|---|---|
| Grype (`dbCacheDir`) | 3.8 GB | about 7.5 GB |
| Trivy (`trivyCacheDir`): vulnerability DB 2.0 GB, Java index DB 1.6 GB, scan cache | 3.6 GB | the same: Trivy rewrites in place |

Plan for roughly **12 GB of ephemeral storage per pod** (and set
`resources.requests/limits.ephemeral-storage` accordingly if your nodes
enforce it), more over time: the databases grow. A node that cannot hold it
evicts the pod; a refresh that runs out of disk fails and is logged, and the old
database stays.

**Memory.** The refresh itself needs little: the engines' download commands peaked at about
220 MiB of process memory (anonymous memory, sampled from the container's cgroup)
for both engines. What counts against a container's memory limit on top of that is
the page cache of the multi-gigabyte files they write, and when a limit is
tight, the kernel can fall behind writing it out. Measured with the image run
with a read-only root filesystem and the volumes as the chart mounts them,
refreshing both engines from a database that was due: no problem at 3 GiB and
1.5 GiB; at 1 GiB it succeeded twice and was once killed (both downloads, within
seconds); at 512 MiB and 256 MiB it was killed every time. A killed download is
only a failed refresh: the adapter logs it at `warn`, keeps the old database and
retries early, and does not exit. The chart's default limit of 4 GiB leaves room
for two concurrent scans (each runs two engines) next to a refresh; do not go
below 1.5 GiB. The memory *request* can stay small (256 MiB).

**Time.** On a cold start the three init containers took about 85 s (Grype), 16 s
and 38 s (Trivy) on a fast link, so the pod becomes ready after roughly two
minutes. The adapter container is not started before they finish.

**Trivy's version check.** Every Trivy run, scans included, contacts
`check.trivy.dev` once (observed with the logging proxy). It is Trivy's version
check, sent with anonymous telemetry. It is best-effort by Trivy's own source
(`pkg/notification`: a 3-second timeout, failures logged at debug level only), so
a scan does not depend on it; we did not block the host in our runs, so that
remains a reading of the source, not a measurement. The adapter leaves it as it
is. To switch it off, set `TRIVY_SKIP_VERSION_CHECK=true` and
`TRIVY_DISABLE_TELEMETRY=true` on the adapter container (both are needed: with
only the first, Trivy still sends the telemetry request).

## What the CI checks are

In `.github/workflows/ci.yml`, job `chart`:

* the chart renders for `engines=grype` and for `engines=grype,trivy`,
  and the rendered output contains the engine-specific settings each
  configuration needs, including the Java database init container and the
  refresher, age-limit and concurrency settings;
* the rendered Deployment has no duplicate env key in any container,
  init containers included (hurdle 1);
* `HOME` and `TMPDIR` are set in every container, for both engine
  configurations (hurdle 3);
* `replicaCount > 1` fails to render, because the job store is in memory
  and Harbor must poll the instance that ran the scan.

Hurdle 2 is a property of the cluster, not of the chart, so it is not
something CI can assert. The small default request is the mitigation, and
the reasoning is in `values.yaml` next to the value.

## Harbor registration

One more thing that is not a Kubernetes problem but shows up at the same
moment: when you add the scanner in Harbor, tick **Use internal registry
address**. Without it Harbor hands the adapter its external address, and
Grype rejects the resulting token realm:

```
invalid realm in www-authenticate: … is a private or link-local address
```
