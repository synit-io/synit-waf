#!/bin/bash
set -euo pipefail

E2E_DIR="$(cd "$(dirname "$0")/../test/e2e" && pwd)"
DATA_DIR=$(mktemp -d "${TMPDIR:-/tmp}/synit-e2e.XXXXXXXX")
export DATA_DIR
project="synit-e2e-$(printf '%s' "${DATA_DIR##*.}" | tr '[:upper:]' '[:lower:]')"
echo "Docker test project $project in $DATA_DIR"
compose() {
  docker compose --env-file /dev/null -p "$project" -f "$E2E_DIR/docker-compose.yml" -f "$overlay" "$@"
}
started=false
cleanup() {
  if "$started"; then
    compose down --rmi local || { echo "Cleanup failed for $project ($DATA_DIR)" >&2; exit 1; }
  fi
  rm -rf "$DATA_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
chmod 755 "$DATA_DIR"
umask 022
# Derive both test services from the rendered WAF configuration. Use
# isolated mounts and the local build, without real accounts or sidecars.
for template in docker-compose.yml docker-compose-llm.yml; do
  LLM_MODEL_DIR="$DATA_DIR" LLM_GUARD_AUTH_TOKEN=unused-for-rendering \
    docker compose --env-file /dev/null -f "$E2E_DIR/../../deploy/self-hosted/$template" config --format json |
    python3 -c '
import json, os, sys
from pathlib import Path
service = json.load(sys.stdin)["services"]["synit-waf"]
env = service["environment"]
assert "WAF_GLOBAL_ACME_AGREE_TOS" not in env and "WAF_GLOBAL_ACME_EMAIL" not in env
assert env["WAF_GLOBAL_ADMIN_ADDRESS"] == "0.0.0.0:9090"
assert service["command"] == ["-config", "/etc/waf/config/config.yml"]
assert any(v["target"] == "/etc/waf/config" and v["read_only"]
           and Path(v["source"]).name == "config" for v in service["volumes"])
for key in ("image", "depends_on", "secrets", "ports", "networks", "restart"):
    service.pop(key, None)
env.pop("WAF_CROWDSEC_KEY_FILE", None)

env["WAF_GLOBAL_ACME_ENABLED"] = "false"
service["volumes"] = [v for v in service["volumes"] if v["target"] == "/etc/waf/config"]
service["volumes"][0]["source"] = os.environ["DATA_DIR"]
services = {"synit-waf": service}
if "WAF_LLM_SIDECAR_TOKEN" in env:
    services["synit-llm-guard"] = {
        "image": "hashicorp/http-echo@sha256:fcb75f691c8b0414d670ae570240cbf95502cc18a9ba57e982ecac589760a186",
        "command": ["-listen=:5001", "-text={\"scores\":[1]}"],
    }
json.dump({"services": services}, sys.stdout)
' > "$DATA_DIR/$template.json"
done

cat <<'EOF' > "$DATA_DIR/config.yml"
global_settings:
  log_level: "DEBUG"
  admin_address: "127.0.0.1:9091"

waf_rule_sets:
  "base-protection": |
    SecRuleEngine On
    SecRule ARGS:test "@contains blockme" "id:110002,phase:1,deny,status:403,msg:'blocked'"
  "advanced-protection": |
    SecRule REQUEST_HEADERS:User-Agent "@contains sqlmap" "id:120004,phase:1,deny,status:403,msg:'blocked-ua'"

tenants:
  "e2e.test":
    upstreams:
      - url: "http://upstream:5678"
    security:
      waf_enabled: true
      paranoia_level: 1
      include_rule_sets:
        - "base-protection"
        - "advanced-protection"
EOF

for template in docker-compose.yml docker-compose-llm.yml; do
  overlay="$DATA_DIR/$template.json"
  if [ "$template" = docker-compose-llm.yml ]; then
    cat >> "$DATA_DIR/config.yml" <<'EOF'
      llm_protection:
        enabled: true
        mode: ml
        action: deny
        fail_mode: open
        threshold: 0.8
        sidecar_url: http://synit-llm-guard:5001/v1/detect
        sidecar_token_env: WAF_LLM_SIDECAR_TOKEN
        inspect_paths: ["/chat"]
EOF
  fi
  started=true
  compose up -d --build
  echo "Started $project using $template"
  public="http://$(compose port synit-waf 80)"
  admin="http://$(compose port synit-waf 9090)"

  # Compose starts both containers concurrently, so listener liveness alone does
  # not guarantee that the upstream is ready for routing.
  ready=0
  for _ in {1..30}; do
    if curl -fsS "$public"/healthz | grep "ok" >/dev/null &&
      curl -fsS "$admin"/readyz | grep '"ready":true' >/dev/null; then
      ready=1
      break
    fi
    sleep 1
  done
  if [ "$ready" != "1" ]; then
    compose logs
    exit 1
  fi

  response=$(curl -fsS -H "Host: e2e.test" "$public"/)
  test "$response" = "upstream-ok"
  if [ "$template" = docker-compose.yml ]; then
    compose stop -t 35 synit-waf
    compose down
  else
    # Fail-open ensures an unavailable guard cannot masquerade as a denial.
    for _ in {1..30}; do
      status=$(curl -sS -o /dev/null -w "%{http_code}" -H "Host: e2e.test" -H "Content-Type: text/plain" -d hello "$public/chat")
      if [ "$status" = 403 ]; then break; fi
      sleep 1
    done
    test "$status" = 403
    curl -fsS "$admin/metrics" | grep 'synit_waf_dependency_last_success{component="llm_guard",tenant="e2e.test"} 1' >/dev/null
  fi
done

status=$(curl -sS -o /dev/null -w "%{http_code}" -H "Host: e2e.test" "$public/?test=blockme")
test "$status" = "403"

status=$(curl -sS -o /dev/null -w "%{http_code}" -H "Host: e2e.test" -H "User-Agent: sqlmap" "$public"/)
test "$status" = "403"

curl -fsS "$admin"/readyz | grep '"ready":true' >/dev/null
curl -fsS "$admin"/metrics | grep "synit_waf_http_requests_total" >/dev/null

cat <<'EOF' > "$DATA_DIR/next.yml"
global_settings:
  log_level: "DEBUG"
  admin_address: "127.0.0.1:9091"
waf_rule_sets:
  "base-protection": |
    SecRuleEngine On
    SecRule ARGS:test "@contains blockme" "id:110002,phase:1,deny,status:403,msg:'blocked'"
tenants:
  "e2e.test":
    upstreams:
      - url: "http://upstream:5678"
    security:
      waf_enabled: true
      audit_mode: true
      paranoia_level: 1
      include_rule_sets: ["base-protection"]
EOF

cp "$DATA_DIR/config.yml" "$DATA_DIR/previous"
mv "$DATA_DIR/next.yml" "$DATA_DIR/config.yml"
reloaded=0
for _ in {1..30}; do
  status=$(curl -sS -o /dev/null -w "%{http_code}" -H "Host: e2e.test" "$public/?test=blockme" || true)
  if [ "$status" = "200" ]; then
    reloaded=1
    break
  fi
  sleep 1
done
if [ "$reloaded" != "1" ]; then
  echo "audit-mode policy was not applied within 30s (last status: $status)" >&2
  compose logs synit-waf
  exit 1
fi
curl -fsS "$admin"/metrics | grep 'synit_waf_audit_mode_events_total{tenant="e2e.test"} [1-9]' >/dev/null

# The original main file and a new shard must both take effect without restart.
mv "$DATA_DIR/previous" "$DATA_DIR/config.yml"
mkdir "$DATA_DIR/tenants.d"
cat > "$DATA_DIR/shard" <<'EOF'
tenants:
  shard.test:
    upstreams:
      - url: http://upstream:5678
    security:
      waf_enabled: false
EOF
mv "$DATA_DIR/shard" "$DATA_DIR/tenants.d/tenant.yml"
for _ in {1..30}; do
  status=$(curl -sS -o /dev/null -w "%{http_code}" -H "Host: e2e.test" "$public/?test=blockme")
  if [ "$status" = "403" ] && curl -fsS -H 'Host: shard.test' "$public/" | grep upstream-ok >/dev/null; then
    break
  fi
  sleep 1
done
test "$status" = 403
curl -fsS -H 'Host: shard.test' "$public/" | grep upstream-ok >/dev/null
wait_shard_status() {
  local host=$1 expected=$2 result
  for _ in {1..30}; do
    result=$(curl -sS -o /dev/null -w "%{http_code}" -H "Host: $host" "$public/")
    if [ "$result" = "$expected" ]; then return 0; fi
    sleep 1
  done
  echo "Expected $expected for $host, got $result" >&2
  return 1
}
sed 's/shard.test/replacement.test/' "$DATA_DIR/tenants.d/tenant.yml" > "$DATA_DIR/replacement"
mv "$DATA_DIR/replacement" "$DATA_DIR/tenants.d/tenant.yml"
wait_shard_status replacement.test 200
wait_shard_status shard.test 403
rm "$DATA_DIR/tenants.d/tenant.yml"
wait_shard_status replacement.test 403
container=$(compose ps -q synit-waf)
compose stop -t 35 synit-waf
test "$(docker inspect -f '{{.State.ExitCode}}' "$container")" = 0

echo "Docker E2E tests passed."
