#!/usr/bin/env bash
# Run OpenID Foundation plans against the playground.
# Usage: conformance/run.sh [--keep] [plan...]
# Without a plan, it runs them all, in the order of PLAN_ORDER.
# --keep leaves the containers running, to read the logs at
# https://localhost.emobix.co.uk:8443.
set -euo pipefail

cd "$(dirname "$0")"

STATIC="[server_metadata=discovery][client_registration=static_client]"
PLAN_ORDER=(
    config basic dynamic dynamic-id_token dynamic-id_token-token dynamic-code-id_token dynamic-code-token dynamic-code-id_token-token
    implicit hybrid
    formpost-basic formpost-implicit formpost-hybrid
    rp-initiated-logout backchannel-logout
)
declare -A PLANS=(
    [config]="oidcc-config-certification-test-plan"
    [basic]="oidcc-basic-certification-test-plan$STATIC"
    [dynamic]="oidcc-dynamic-certification-test-plan[response_type=code]"
    [dynamic-id_token]="oidcc-dynamic-certification-test-plan[response_type=id_token]"
    [dynamic-id_token-token]="oidcc-dynamic-certification-test-plan[response_type=id_token token]"
    [dynamic-code-id_token]="oidcc-dynamic-certification-test-plan[response_type=code id_token]"
    [dynamic-code-token]="oidcc-dynamic-certification-test-plan[response_type=code token]"
    [dynamic-code-id_token-token]="oidcc-dynamic-certification-test-plan[response_type=code id_token token]"
    [implicit]="oidcc-implicit-certification-test-plan$STATIC"
    [hybrid]="oidcc-hybrid-certification-test-plan$STATIC"
    [formpost-basic]="oidcc-formpost-basic-certification-test-plan$STATIC"
    [formpost-implicit]="oidcc-formpost-implicit-certification-test-plan$STATIC"
    [formpost-hybrid]="oidcc-formpost-hybrid-certification-test-plan$STATIC"
    [rp-initiated-logout]="oidcc-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=dynamic_client]"
    [backchannel-logout]="oidcc-backchannel-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=dynamic_client]"
)
declare -A CONFIGS=(
    [config]=config.json
    [basic]=config.json
    [dynamic]=dynamic.json
    [dynamic-id_token]=dynamic.json
    [dynamic-id_token-token]=dynamic.json
    [dynamic-code-id_token]=dynamic.json
    [dynamic-code-token]=dynamic.json
    [dynamic-code-id_token-token]=dynamic.json
    [implicit]=config.json
    [hybrid]=config.json
    [formpost-basic]=config.json
    [formpost-implicit]=config.json
    [formpost-hybrid]=config.json
    [rp-initiated-logout]=dynamic.json
    [backchannel-logout]=dynamic.json
)
USAGE="Usage: conformance/run.sh [--keep] [plan...]
Plans: ${PLAN_ORDER[*]}"
SUITE_URL=https://localhost.emobix.co.uk:8443/
STOP_COMMAND="docker compose -f conformance/compose.yaml down --volumes"

keep=false
selected=()
for argument in "$@"; do
    case $argument in
        --keep) keep=true ;;
        *)
            if [ -z "${PLANS[$argument]+set}" ]; then
                echo "$USAGE" >&2
                exit 2
            fi
            selected+=("$argument")
            ;;
    esac
done
if [ ${#selected[@]} -eq 0 ]; then
    selected=("${PLAN_ORDER[@]}")
fi

plan_arguments=()
for name in "${selected[@]}"; do
    plan_arguments+=("${PLANS[$name]}" "${CONFIGS[$name]}")
done

# The runner files come from the tag of the suite image in compose.yaml.
# The image may also carry a digest: registry/name:tag@sha256:...
SUITE_IMAGE=$(docker compose config --images | grep '^registry.gitlab.com/openid/conformance-suite[:@]' || true)
SUITE_IMAGE=${SUITE_IMAGE%%@*}
case $SUITE_IMAGE in
    registry.gitlab.com/openid/conformance-suite:?*)
        SUITE_TAG=${SUITE_IMAGE##*:}
        ;;
    *)
        echo "compose.yaml has no tagged registry.gitlab.com/openid/conformance-suite image." >&2
        exit 1
        ;;
esac
RAW_URL=https://gitlab.com/openid/conformance-suite/-/raw/$SUITE_TAG/scripts
CACHE=.cache/$SUITE_TAG

# A second run would reuse the containers of the first one, then remove them.
if [ -n "$(docker compose ps --all --quiet)" ]; then
    echo "A conformance stack already exists. Stop it with:" >&2
    echo "$STOP_COMMAND" >&2
    exit 1
fi

# The runner loads the client certificates of this folder. The plans of this
# script need none.
mkdir -p "$CACHE/certs-keys"
for file in run-test-plan.py conformance.py test_plan_parser.py; do
    if [ ! -f "$CACHE/$file" ]; then
        curl --fail --silent --show-error --location --retry 3 --max-time 60 \
            --output "$CACHE/$file.tmp" "$RAW_URL/$file"
        mv "$CACHE/$file.tmp" "$CACHE/$file"
    fi
done

# The suite nginx certificate has no SAN, so the playground cannot fetch
# the suite URLs (jwks_uri, sector_identifier_uri, request_uri). Each run
# makes a new certificate. It lasts 30 days, so a stack kept with --keep
# still works the next days. The playground trusts it with SSL_CERT_FILE.
mkdir -p tls
if ! output=$(openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
    -subj "/CN=localhost.emobix.co.uk" \
    -addext "subjectAltName=DNS:localhost.emobix.co.uk" \
    -keyout tls/suite.key -out tls/suite.crt 2>&1); then
    printf '%s\n' "$output" >&2
    exit 1
fi

# The runner does not create its export folder.
rm -rf results
mkdir results

stop() {
    local status=$?
    trap - EXIT INT TERM
    rm -rf "${work:-}"
    if [ "$status" -ne 0 ]; then
        docker compose logs --no-color app caddy server nginx > results/compose.log 2>&1 || true
        echo "The container logs are in conformance/results/compose.log." >&2
    fi
    if [ "$keep" = true ]; then
        echo "The containers are still running. Stop them with:"
        echo "$STOP_COMMAND"
    else
        docker compose down --volumes
    fi
    exit "$status"
}

trap stop EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Each plan has its own expected results. A plan with no entry has no file.
# The runner reports the entries of the plans it did not run as unused.
work=$(mktemp -d)
expected_failures=$work/expected-failures.json
expected_skips=$work/expected-skips.json
for kind in failures skips; do
    files=()
    for name in "${selected[@]}"; do
        if [ -f "expected-$kind/$name.json" ]; then
            files+=("expected-$kind/$name.json")
        fi
    done
    if [ ${#files[@]} -eq 0 ]; then
        echo "[]" > "$work/expected-$kind.json"
    else
        jq -s add "${files[@]}" > "$work/expected-$kind.json"
    fi
done

docker compose up --build --detach --wait

echo "Waiting for the suite..."
tries=0
until curl --fail --silent --insecure --max-time 5 --output /dev/null "$SUITE_URL"; do
    tries=$((tries + 1))
    if [ "$tries" -ge 90 ]; then
        echo "The suite did not start." >&2
        exit 1
    fi
    sleep 2
done

CONFORMANCE_SERVER=$SUITE_URL \
CONFORMANCE_SERVER_MTLS=https://localhost.emobix.co.uk:8444/ \
CONFORMANCE_DEV_MODE=1 \
uv run --only-group conformance python "$CACHE/run-test-plan.py" \
    --expected-failures-file "$expected_failures" \
    --expected-skips-file "$expected_skips" \
    --export-dir results \
    --verbose \
    "${plan_arguments[@]}"
