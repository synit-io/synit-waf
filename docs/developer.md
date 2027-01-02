# Developer guide

This guide covers repository setup, local execution, verification, optional services, continuous integration, and releases.

For runtime setup and policy details, see the [onboarding guide](./onboarding.md) and [configuration guide](./configuration.md). Contribution rules (DCO sign-off, pull request conventions) are in [CONTRIBUTING.md](../CONTRIBUTING.md).

## Prerequisites

- Go 1.27.5 or newer; all three modules declare `go 1.27.5`. CI resolves the newest 1.27.x patch release; the Dockerfiles pin their Go builder version and supported Distroless Debian 13 runtime digest.
- Git
- Docker with the Compose plugin for the container image and the Docker end-to-end test
- `curl` for manual HTTP checks
- `golangci-lint` v2 for `make lint`. CI uses v2.15.0, which supports Go 1.27 export data, compiled with the CI Go toolchain (`install-mode: goinstall`). Recompiling an older linter with newer Go does not update its importer support. Prebuilt binaries also refuse a `go.mod` targeting a newer Go than their build toolchain. Locally, install it the same way: `go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0`.
- `python3` for `make check-links`
- optional: `actionlint`, `kubeconform`, and `shellcheck` to run the asset checks that CI runs

## Repository layout

The repository contains three Go modules:

| Module | Path | Binary |
|---|---|---|
| `github.com/synit-io/synit-waf` | `/` | `synit-waf` (`cmd/synit-waf`) |
| `github.com/synit-io/synit-waf/services/ai-logs-receiver` | `services/ai-logs-receiver` | `ai-logs-receiver` |
| `github.com/synit-io/synit-waf/services/synit-llm-guard` | `services/synit-llm-guard` | `synit-llm-guard` |

There is no `go.work` file; run Go commands inside the module you work on. `tools/thirdparty` belongs to the root module.

- `cmd/synit-waf/`: process entry point and flags
- `internal/waf/`: configuration, request pipeline, proxying, health, logging, and metrics
- `services/ai-logs-receiver/`: log-ingestion service
- `services/synit-llm-guard/`: classifier sidecar
- `tools/thirdparty/`: generator for the third-party notice bundle
- `third_party/`: generated notices and manifest for the WAF binary (each service has its own copy)
- `assets/`: sample configuration, examples, rule profiles, OpenAPI description, Swarm example
- `deploy/`: Compose and Kubernetes templates
- `scripts/`: host and Docker end-to-end runners
- `test/e2e/`: black-box integration tests
- `docs/`: operator and developer documentation; `docs/design/` holds design notes and proposals

## Set up dependencies

Clone the repository and download dependencies without rewriting module files:

```bash
git clone https://github.com/synit-io/synit-waf.git
cd synit-waf

go mod download
(cd services/ai-logs-receiver && go mod download)
(cd services/synit-llm-guard && go mod download)
```

Use `go mod tidy` only when a source or dependency change requires it, then review the `go.mod` and `go.sum` changes and regenerate the third-party notices (see [Third-party notices](#third-party-notices)).

## Build

```bash
make build
./bin/synit-waf -version
```

`make build` runs `CGO_ENABLED=0 go build -trimpath` and injects the version with `-ldflags "-X github.com/synit-io/synit-waf/internal/waf.Version=..."`. The version is `git describe --tags --always --dirty`: the exact tag on a tagged commit, otherwise the last tag plus distance and commit (`v1.0.0-3-gabc1234`), or the commit alone in a repository without tags. Override it with `make build VERSION=v1.2.3`.

Direct builds work as well:

```bash
go build -o bin/synit-waf ./cmd/synit-waf
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o bin/synit-waf-linux-arm64 ./cmd/synit-waf
```

The binary has no cgo dependencies. Build the container image with:

```bash
make docker-build          # synit-waf:local, VERSION from git describe
docker build --build-arg VERSION=v1.0.0 -t synit-waf:local .
```

The root `Dockerfile` copies only `go.mod`, `go.sum`, `cmd/`, `internal/`, `assets/rules/`, `third_party/`, `LICENSE`, and `NOTICE`; `.dockerignore` excludes the rest of the repository. The runtime image is distroless, runs as UID `65532`, installs the binary at `/usr/local/bin/synit-waf`, and carries `LICENSE`, `NOTICE`, and the third-party notices under `/usr/share/doc/synit-waf/`.

## Run locally

Start an upstream service, create a config that maps a hostname to it, and run the WAF on an unprivileged port. The [onboarding guide](./onboarding.md) provides a complete example.

```bash
go run ./cmd/synit-waf -config /absolute/path/config.yml -validate-config
EDGE_WAF_ADDR=127.0.0.1:8080 go run ./cmd/synit-waf -config /absolute/path/config.yml
```

Flags and environment variables:

- `-config`: configuration file path; default `/etc/waf/config.yml`
- `-validate-config`: validate and exit
- `-validate-runtime`: additionally prepare local runtime assets without starting servers or probing dependencies
- `-version`: print version and exit
- `EDGE_WAF_CONFIG`: default configuration path
- `EDGE_WAF_ADDR`: plain HTTP listen address; default `:80`; must differ from `global_settings.admin_address`

The same loader powers startup, reload, and `-validate-config`: it merges sibling `tenants.d` files, rejects duplicate tenants, applies environment overrides and `*_FILE` secrets, sets defaults, and validates the result.

## Test and verify

```bash
make vet               # go vet in all three modules
make test              # go test -race ./internal/... ./cmd/...
make test-crs          # 297 CRS requests across paranoia levels 1–4
make test-services     # go test -race in both service modules
make lint              # golangci-lint in all three modules
make notices-check     # go run ./tools/thirdparty -check
make validate-examples # -validate-config for assets/config.sample.yml and assets/examples/*.yml
make check-links       # relative links and anchors in every *.md file
make test-e2e-host     # ./scripts/run-e2e.sh
make test-e2e-docker   # ./scripts/run-docker-e2e.sh
```

`make test` excludes `test/e2e`; the host end-to-end script runs those tests against a locally started process. The Docker suite builds the current source, proves proxying, rule enforcement, readiness, metrics, and audit mode against a local upstream, and removes its containers on exit.

Do not report a check as passing unless it was run. Concurrency, cache, or shared-state changes must include race testing.

### Test the profiles with CRS

Run `make test-crs` from the repository root with Python 3 and a race-enabled Go toolchain. The script downloads any missing modules using Go, copies the recommended Coraza configuration and CRS rules into a temporary directory, and removes it after the run. The root Go module selects the versions (currently Coraza 3.9.0 and CRS 4.30.0).

The four levels of each profile can run in parallel. Each level has its own in-memory WAF and runs its requests in sequence with audit file output disabled. The restricted API tests send the same JSON to the same route with an allowed POST and a blocked PUT. They check which rule matched because different rules can return the same HTTP 403 response. The command bypasses the Go test result cache and fails on test errors, skipped tests, duplicate inputs within a profile and level, or fewer passing requests than shown in any cell.

| Profile | PL1 | PL2 | PL3 | PL4 | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| WordPress | 55 | 60 | 60 | 61 | 236 |
| API Strict | 12 | 12 | 14 | 15 | 53 |
| API Strict with restricted methods | 2 | 2 | 2 | 2 | 8 |
| Total | 69 | 74 | 76 | 78 | 297 |

Plain `make test` skips this integration test unless `SYNIT_TEST_CRS_DIR` is set. To try your own fixture containing `coraza.conf-recommended`, `crs-setup.conf` and `rules/`, run the Go test directly.

```bash
SYNIT_TEST_CRS_DIR=/path/to/fixture go test -race -count=1 -v ./internal/waf -run '^TestCRSProfiles$'
```

For deployment paths and the scope of exclusions, see [Combining a profile with CRS](./configuration.md#combining-a-profile-with-crs).

## Configuration changes

When changing the schema:

1. Update types in `internal/waf/config.go`.
2. Add boundary checks in `internal/waf/config_validation.go`.
3. Add table-driven tests for valid and invalid values.
4. Update `assets/config.sample.yml`, the relevant examples, and `docs/configuration.md`; run `make validate-examples`.
5. Verify startup and reload behavior, not only YAML unmarshalling.

Keep environment overrides explicit in `ApplyEnvOverrides`. Invalid overrides must reject the candidate, and the shared `LoadConfig` path must apply them identically at startup and reload. Secrets that may live in a file go through `secretEnv`, which reads `<NAME>_FILE` when `<NAME>` is unset. Rule IDs `440000`-`440099` are reserved for generated directives; a new built-in rule takes the next free ID in that range and is added to the table in `docs/configuration.md`.

## Request-pipeline changes

`ProxyHandler.ServeHTTP` in `internal/waf/middleware_serve.go` runs these stages in order:

1. client IP resolution (`trust_forwarded_for` with `trusted_proxy_cidrs`) and tenant lookup by `Host`;
2. global IP block list, then the allow list is noted;
3. GeoIP country policy of the matched tenant (skipped for allow-listed clients);
4. global rate limit (skipped for allow-listed clients);
5. rejection of unknown hosts with `403`;
6. per-tenant rate limit (skipped for allow-listed clients);
7. JWT validation, then Basic Auth;
8. CrowdSec;
9. Coraza, GraphQL, and LLM inspection (skipped for allow-listed clients and for a valid `X-Synit-Dev-Bypass` header);
10. healthy upstream selection, then the reverse proxy: forwarding headers and request transforms in `Rewrite`, response masking, circuit breaking, and response transforms in `ModifyResponse`.

The access log line and the request metrics are written in a deferred function, so they also cover panics. Order is security behavior: add tests when moving or inserting a control, especially around allow-listed clients and the development bypass header.

## Optional services

**GitHub workflows build and publish only the main WAF container image. Build companion images yourself using the service directory as the Docker context; see [deployment models](./deployment_models.md#build-the-optional-services).** Go linting, tests, and security checks still cover all three modules.

### AI logs receiver

The receiver requires `AI_LOG_TOKENS`, a JSON object mapping tenant IDs to bearer tokens of at least 32 characters:

```bash
cd services/ai-logs-receiver
AI_LOG_TOKENS='{"demo":"'"$(openssl rand -hex 32)"'"}' \
LOGS_DIR=./logs \
PORT=8082 \
go run .
```

It exposes `GET /healthz`, `GET /readyz`, and the authenticated `POST /logs` for `application/x-ndjson` batches and single `application/json` events. See its [README](../services/ai-logs-receiver/README.md).

### LLM guard

Run the classifier sidecar with an exported Hugging Face-compatible ONNX model directory:

```bash
cd services/synit-llm-guard
MODEL_PATH=/absolute/path/to/model \
AUTH_TOKEN="$(openssl rand -hex 32)" \
PORT=5001 go run .
```

It exposes `/livez`, `/readyz`, and the bearer-authenticated `POST /v1/detect`. Startup fails without `MODEL_PATH` and `AUTH_TOKEN`. Inference uses Hugot's pure-Go ONNX path, so no ONNX Runtime shared library is required. See its [README](../services/synit-llm-guard/README.md).

## Third-party notices

`tools/thirdparty` generates `third_party/THIRD_PARTY_NOTICES.txt` and `third_party/manifest.json` for the WAF and identical copies under each service directory. It resolves the compiled dependencies of every binary for its supported platforms (the WAF release matrix and both Linux image architectures for the companion services, so the result does not depend on the host), identifies each dependency's SPDX licence, and collects the licence and notice files.

```bash
go run ./tools/thirdparty            # regenerate after a dependency change
go run ./tools/thirdparty -check     # CI: fail on drift or a GPL/AGPL/LGPL dependency
go run ./tools/thirdparty -root /path/to/checkout
```

Commit the regenerated files with the dependency change. Details are in [third_party.md](./third_party.md).

## CI

The [CRS regression tests](../.github/workflows/crs.yml) workflow runs `make test-crs` on pushes to every branch, tag pushes and pull requests. The job has read-only access to repository contents and a 15-minute timeout. `setup-go` caches modules and build outputs using the root `go.sum` so changes to service dependencies alone do not invalidate this cache. Each run rebuilds the temporary rules directory and uses `-count=1` to run every request again.

`.github/workflows/ci.yml` runs on pushes to `main` and `dev` and on pull requests. Runs are grouped by head branch so a push and its pull request do not run twice, and a newer run cancels an older one for the same branch. Jobs:

- Lint (Go): `golangci-lint` for all three modules.
- Unit Tests (Go): `gofmt` check, `go vet`, race tests for all three modules, `go mod verify`, `tools/thirdparty -check`, and `govulncheck`.
- Validate Workflows and Deployment Assets: `actionlint`, `kubeconform` for `deploy/kubernetes/`, `shellcheck`, `-validate-config` for every sample and example configuration, `docker compose config` for every Compose file, a YAML parse of `assets/openapi.yaml`, and `make check-links`.
- Build WAF Container Image: builds only the main WAF image without pushing and runs `synit-waf -version` in it. Companion images are built manually by operators.
- E2E (Host) and E2E (Docker).

Static security analysis runs inside the lint job: `gosec` is enabled in `.golangci.yml` next to `staticcheck`, and `govulncheck` covers known vulnerabilities in dependencies. There is no CodeQL workflow; it needs GitHub code scanning on the repository, which is a repository setting rather than something the workflow can provide. Enable GitHub's CodeQL default setup in the repository settings if code-scanning alerts in the Security tab are wanted; no workflow file is required for that. `.github/dependabot.yml` keeps Go modules, Dockerfiles, published Compose and Kubernetes image references, and GitHub Actions current; local optional-service tags and registry placeholders are ignored. After a Dependabot Go update, run `make notices` and include the generated files in the same pull request so the notices freshness check passes. All third-party actions are pinned to a commit SHA.

## Release workflow

Releases are tag-driven through `.github/workflows/release.yml`.

Before tagging:

1. Review the release notes the workflow will generate. The commit history is the changelog: `scripts/release-notes.sh` groups the Conventional Commits between the previous tag and the new tag by type. Preview them with `git tag -f preview HEAD && ./scripts/release-notes.sh preview; git tag -d preview` and fix commit subjects with an interactive rebase before the branch is published. Commit conventions are in `CONTRIBUTING.md` and `AGENTS.md`.
2. Update every document affected by the release and run `make vet test test-services lint notices-check validate-examples check-links`.
3. Merge the release commit to `main` and wait for CI.
4. Create and push a SemVer tag with a `v` prefix:

```bash
git tag -s v1.0.0 -m "v1.0.0"
git push origin v1.0.0
```

A tag with a pre-release suffix (`v1.1.0-rc.1`) is published as a pre-release. The workflow:

- verifies formatting, modules, tests, `govulncheck`, and the third-party notices on the tagged commit;
- builds only the main `synit-waf` image for `linux/amd64` and `linux/arm64` with SBOM and provenance attestations, and publishes it exclusively to Docker Hub as `synitio/synit-waf:X.Y.Z`. A stable release also receives the floating tags `X.Y`, `X`, and `latest` when it is the newest release of that line; a pre-release only gets its exact version. Docker Hub needs the repository secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`;
- builds `synit-waf` binaries for Linux (amd64, arm64, 386, armv7), macOS (amd64, arm64), and Windows (amd64, arm64, 386);
- publishes a GitHub Release whose notes are the grouped commit list plus the image references, together with the binaries, `THIRD_PARTY_NOTICES.txt`, `manifest.json`, `SHA256SUMS`, and a build provenance attestation for the checksums.

`workflow_dispatch` with an existing tag reruns the release for that tag. Rerunning an older tag never moves `latest`. After completion, verify the release notes, assets, image architectures, and tags.

The Docker job runs `python3 scripts/test-docker-isolation.py`. It starts two
concurrent scenarios, interrupts one after startup and checks both projects
for leftover containers, networks, volumes, local images and temporary files.
Use `make test-e2e-docker` for one complete scenario. Both need Docker Compose
v2 or later, Python 3 and curl.

The test derives WAF service settings from both rendered self-hosted templates.
It keeps the command, admin override, read-only root, temporary filesystem and
capability restrictions. It substitutes the local build, temporary mounts,
ephemeral loopback ports and an echo upstream. It disables ACME and uses no external services or real credentials.
The LLM template keeps its token environment mapping and calls a local
HTTP substitute returning a fixed high score. The test verifies a denial
and a successful guard observation. It does not exercise ONNX inference
or token verification by the guard. `TestCertificateAcquisitionRecovery`
exercises CertMagic storage, failed issuance and a successful retry using
a temporary local issuer without contacting a public certificate authority. Both services must start and route traffic.
The second also exercises atomic reload, rollback, shard creation, replacement
and deletion, and graceful shutdown. CI also runs `-validate-runtime` against
the basic example before deployment tests.
