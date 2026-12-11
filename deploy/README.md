# Building and releasing the image

## Building

```bash
docker build -t harbor-scanner-ensemble:dev .
```

The image carries both engines. Their binaries are copied, unchanged, out of
the official images, so upgrading an engine is a rebuild, never a surprise at
runtime. The versions are build arguments with the tested pair as default:

| Argument | Default | Image it selects |
|---|---|---|
| `GRYPE_VERSION` | `v0.122.1` | `anchore/grype:${GRYPE_VERSION}` (note the leading `v`) |
| `TRIVY_VERSION` | `0.77.0` | `aquasec/trivy:${TRIVY_VERSION}` (no leading `v`) |

```bash
docker build \
  --build-arg GRYPE_VERSION=v0.122.1 \
  --build-arg TRIVY_VERSION=0.77.0 \
  -t harbor-scanner-ensemble:dev .
```

Build arguments cannot be expanded inside `COPY --from=<image>`, so each
engine image is a named stage of the Dockerfile and the final stage copies
from the stage name. After changing a version, check that the tag exists for
the platforms you ship (`docker manifest inspect anchore/grype:<tag>`), and
that the binary is still where the Dockerfile copies it from:

```dockerfile
COPY --from=grype /grype               /usr/bin/grype
COPY --from=trivy /usr/local/bin/trivy /usr/bin/trivy
```

The two paths differ between the projects and have moved before; a wrong
path fails the build at that line, or, if the file exists but is not the
binary, at startup.

The Go builder stage runs on the build machine's own platform and
cross-compiles, so a multi-platform image needs no emulation:

```bash
docker buildx build --platform linux/amd64,linux/arm64 \
  -t <registry>/harbor-scanner-ensemble:<tag> --push .
```

(With the plain `docker` driver, build one platform per invocation, e.g.
`docker buildx build --platform linux/arm64 --load .`.)

## Releasing

A release is a Git tag `vMAJOR.MINOR.PATCH` (optionally with a pre-release
suffix such as `-rc.1`). Pushing it runs `.github/workflows/release.yml`,
which publishes two things:

* the image `ghcr.io/techprototyper/harbor-scanner-ensemble` for
  `linux/amd64` and `linux/arm64`, tagged `MAJOR.MINOR.PATCH` and
  `MAJOR.MINOR`, and `latest` unless the tag is a pre-release;
* the Helm chart as `oci://ghcr.io/techprototyper/charts/harbor-scanner-ensemble`,
  with chart version and appVersion set to the tag without its `v`.

The chart's default image tag is its appVersion, so chart `0.3.0` pulls image
`0.3.0`. The workflow does not create a GitHub Release page (create one by hand
if you want one; the one for v0.2.0 was) and it does not run the tests: tag
only a commit whose CI is green.

After the first publish of a package, check two things in its package
settings. For this repository's packages both turned out fine without any
action, but GitHub's behaviour has varied and the check is cheap:

* **Visibility.** A package first pushed by a workflow may start out private,
  in which case neither `helm install` nor the pod can pull it anonymously.
  Here the image and the chart package came out public.
* **Repository link.** The image is linked to this repository through its
  `org.opencontainers.image.source` label. If a package is not linked (check
  the chart package), link it with "Connect repository"; otherwise later
  pushes of the workflow's token may be refused. Here both were linked.

## Building inside a cluster

If your build hosts have no Docker daemon, the same Dockerfile builds with
[Kaniko](https://github.com/GoogleContainerTools/kaniko) as a Job: pack
`go.mod`, `go.sum`, `Dockerfile` and `cmd/` into a ConfigMap, mount it, and
point Kaniko at `dir:///workspace`. Push credentials come from a registry
robot account in a `docker-config` secret.
