#!/bin/bash
# Read-only smoke test for an already deployed cluster example.
set -euo pipefail

stack=${1:?Provide the deployed stack name}
origin=${2:?Provide the HTTP origin of a node running the WAF}
host=${3:?Provide a tenant routed to the example echo upstream}
services=$(docker stack services "$stack" --format '{{.Name}} {{.Replicas}}')
for service in synit-waf upstream-app; do
  replicas=$(awk -v name="${stack}_${service}" '$1 == name {print $2}' <<< "$services")
  if [[ ! "$replicas" =~ ^([1-9][0-9]*)/([1-9][0-9]*)$ ]] || [[ "${BASH_REMATCH[1]}" != "${BASH_REMATCH[2]}" ]]; then
    echo "$service replicas not ready: ${replicas:-missing}" >&2
    exit 1
  fi
done
response=$(curl --fail --silent --show-error --max-time 10 -H "Host: $host" "${origin%/}/")
test "$response" = ok || { echo "Unexpected echo response" >&2; exit 1; }
