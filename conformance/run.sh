#!/usr/bin/env bash
# Run OpenID Foundation plans against the playground.
# Usage: conformance/run.sh [--keep] [--remote] [plan...]
#        conformance/run.sh [--remote] --plan <id> [module...]
#        conformance/run.sh [--remote] --screenshots --plan <id>
# Without a plan, it runs them all, in the order of PLAN_ORDER.
# --keep leaves the containers running, to read the logs at
# https://localhost.emobix.co.uk:8443.
# --remote runs the plans on the suite at CONFORMANCE_SERVER, with the token
# CONFORMANCE_TOKEN, against the playground at CONFORMANCE_TARGET. The suite
# registers its own clients there.
# --plan runs modules again in an existing plan of the suite. Without a
# module, it runs again the modules that need attention. A module may carry
# a variant, as the runner prints it: name[key=value]. Locally, the stack of
# a run with --keep must still be running.
# --screenshots adds screenshots to the REVIEW modules of an existing plan,
# then exports the plan. The scripted browser of the suite saves only HTML.
set -euo pipefail

cd "$(dirname "$0")"

STATIC="[server_metadata=discovery][client_registration=static_client]"
RP_INITIATED=oidcc-rp-initiated-logout-certification-test-plan
BACKCHANNEL=oidcc-backchannel-rp-initiated-logout-certification-test-plan

# The logout plans take the response type when they are created. A run.sh
# plan runs the suite plan once for each response type of its profile, as
# the certification needs. Prints one plan per line.
logout_plans() {
    local plan=$1 response_type
    shift
    for response_type in "$@"; do
        echo "${plan}[response_type=$response_type][client_registration=dynamic_client]"
    done
}

PLAN_ORDER=(
    config basic dynamic dynamic-id_token dynamic-id_token-token dynamic-code-id_token dynamic-code-token dynamic-code-id_token-token
    implicit hybrid
    formpost-basic formpost-implicit formpost-hybrid
    rp-initiated-logout-basic rp-initiated-logout-implicit rp-initiated-logout-hybrid
    backchannel-logout-basic backchannel-logout-implicit backchannel-logout-hybrid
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
    [rp-initiated-logout-basic]=$(logout_plans "$RP_INITIATED" code)
    [rp-initiated-logout-implicit]=$(logout_plans "$RP_INITIATED" "id_token" "id_token token")
    [rp-initiated-logout-hybrid]=$(logout_plans "$RP_INITIATED" "code id_token" "code token" "code id_token token")
    [backchannel-logout-basic]=$(logout_plans "$BACKCHANNEL" code)
    [backchannel-logout-implicit]=$(logout_plans "$BACKCHANNEL" "id_token" "id_token token")
    [backchannel-logout-hybrid]=$(logout_plans "$BACKCHANNEL" "code id_token" "code token" "code id_token token")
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
    [rp-initiated-logout-basic]=dynamic.json
    [rp-initiated-logout-implicit]=dynamic.json
    [rp-initiated-logout-hybrid]=dynamic.json
    [backchannel-logout-basic]=dynamic.json
    [backchannel-logout-implicit]=dynamic.json
    [backchannel-logout-hybrid]=dynamic.json
)
USAGE="Usage: conformance/run.sh [--keep] [--remote] [plan...]
       conformance/run.sh [--remote] --plan <id> [module...]
       conformance/run.sh [--remote] --screenshots --plan <id>
Plans: ${PLAN_ORDER[*]}"
STOP_COMMAND="docker compose -f conformance/compose.yaml down --volumes"

keep=false
remote=false
screenshots=false
plan_id=
arguments=()
while [ $# -gt 0 ]; do
    case $1 in
        --keep) keep=true ;;
        --remote) remote=true ;;
        --screenshots) screenshots=true ;;
        --plan)
            if [ $# -lt 2 ]; then
                echo "$USAGE" >&2
                exit 2
            fi
            plan_id=$2
            shift
            ;;
        -*)
            echo "$USAGE" >&2
            exit 2
            ;;
        *) arguments+=("$1") ;;
    esac
    shift
done

if [ "$screenshots" = true ] && { [ -z "$plan_id" ] || [ ${#arguments[@]} -gt 0 ]; }; then
    echo "$USAGE" >&2
    exit 2
fi

selected=()
if [ -z "$plan_id" ]; then
    for argument in "${arguments[@]}"; do
        if [ -z "${PLANS[$argument]+set}" ]; then
            echo "$USAGE" >&2
            exit 2
        fi
        selected+=("$argument")
    done
    if [ ${#selected[@]} -eq 0 ]; then
        selected=("${PLAN_ORDER[@]}")
    fi
elif [ "$keep" = true ]; then
    echo "--keep has no effect with --plan: the stack keeps running." >&2
    exit 2
fi

if [ "$remote" = true ]; then
    if [ "$keep" = true ]; then
        echo "--keep has no effect with --remote." >&2
        exit 2
    fi
    if [ -z "${CONFORMANCE_TOKEN:-}" ] || [ -z "${CONFORMANCE_TARGET:-}" ]; then
        echo "--remote needs CONFORMANCE_TOKEN and CONFORMANCE_TARGET." >&2
        exit 2
    fi
    SUITE_URL=${CONFORMANCE_SERVER:-https://www.certification.openid.net/}
    SUITE_URL=${SUITE_URL%/}/
    TARGET=${CONFORMANCE_TARGET%/}
    ADMIN_URL=$TARGET/
    runner_env=(
        CONFORMANCE_SERVER="$SUITE_URL"
        CONFORMANCE_SERVER_MTLS="${CONFORMANCE_SERVER_MTLS:-$SUITE_URL}"
    )
else
    SUITE_URL=https://localhost.emobix.co.uk:8443/
    TARGET=https://playground
    # The playground port that compose.yaml publishes on the host.
    ADMIN_URL=http://127.0.0.1:8445/
    runner_env=(
        CONFORMANCE_SERVER="$SUITE_URL"
        CONFORMANCE_SERVER_MTLS=https://localhost.emobix.co.uk:8444/
        CONFORMANCE_DEV_MODE=1
    )
fi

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

# The plans as the suite knows them, one per line. On a remote suite, they
# register their clients.
plan_spec() {
    if [ "$remote" = true ]; then
        echo "${PLANS[$1]//client_registration=static_client/client_registration=dynamic_client}"
    else
        echo "${PLANS[$1]}"
    fi
}

# Run modules again in a plan of the suite, with the expected files of the
# plans of this script.
run_resume() {
    local plans=() name spec
    for name in "${PLAN_ORDER[@]}"; do
        while IFS= read -r spec; do
            plans+=("$name=$spec")
        done < <(plan_spec "$name")
    done
    mkdir -p results
    env "${runner_env[@]}" PYTHONPATH="$CACHE" \
        uv run --only-group conformance python resume.py \
        --plans "${plans[@]}" \
        --expected-failures expected-failures \
        --expected-skips expected-skips \
        --export-dir results \
        --admin-url "$ADMIN_URL" \
        "$@"
}

if [ -n "$plan_id" ]; then
    if [ "$remote" = false ] && [ -z "$(docker compose ps --status running --quiet server)" ]; then
        echo "No suite is running. Run the plans with --keep first." >&2
        exit 1
    fi
    if [ "$screenshots" = true ]; then
        uv run --only-group conformance playwright install chromium
        mkdir -p results
        env "${runner_env[@]}" PYTHONPATH="$CACHE" \
            uv run --only-group conformance python screenshots.py \
            --plan "$plan_id" --base-url "$ADMIN_URL" --export-dir results
        exit
    fi
    run_resume --plan "$plan_id" -- "${arguments[@]}"
    exit
fi

# A second run would reuse the containers of the first one, then remove them.
if [ "$remote" = false ] && [ -n "$(docker compose ps --all --quiet)" ]; then
    echo "A conformance stack already exists. Stop it with:" >&2
    echo "$STOP_COMMAND" >&2
    exit 1
fi

# The suite nginx certificate has no SAN, so the playground cannot fetch
# the suite URLs (jwks_uri, sector_identifier_uri, request_uri). Each run
# makes a new certificate. It lasts 30 days, so a stack kept with --keep
# still works the next days. The playground trusts it with SSL_CERT_FILE.
if [ "$remote" = false ]; then
    mkdir -p tls
    if ! output=$(openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
        -subj "/CN=localhost.emobix.co.uk" \
        -addext "subjectAltName=DNS:localhost.emobix.co.uk" \
        -keyout tls/suite.key -out tls/suite.crt 2>&1); then
        printf '%s\n' "$output" >&2
        exit 1
    fi
fi

# The runner does not create its export folder.
rm -rf results
mkdir results

stop() {
    local status=$?
    trap - EXIT INT TERM
    rm -rf "${work:-}"
    if [ "$remote" = true ]; then
        exit "$status"
    fi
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

work=$(mktemp -d)

# The configs hold {TARGET}, the URL of the tested playground. The runner
# replaces {BASEURL} with the URL of the suite.
for config in config.json dynamic.json; do
    jq --arg target "$TARGET" \
        'walk(if type == "string" then gsub("\\{TARGET\\}"; $target) else . end)' \
        "$config" > "$work/$config"
done

# dynamic.json has no alias, so its plans run their modules in parallel.
# On a remote suite, every plan uses dynamic.json and registers its clients.
plan_arguments=()
for name in "${selected[@]}"; do
    config=$work/${CONFIGS[$name]}
    if [ "$remote" = true ]; then
        config=$work/dynamic.json
    fi
    while IFS= read -r spec; do
        plan_arguments+=("$spec" "$config")
    done < <(plan_spec "$name")
done

# Each plan has its own expected results. A plan with no entry has no file.
# The runner reports the entries of the plans it did not run as unused.
# The configs are copies, so the entries match any configuration file.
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
        jq -s 'add | map(.["configuration-filename"] = "*")' "${files[@]}" > "$work/expected-$kind.json"
    fi
done

# The Dynamic plans have oidcc-server-rotate-keys. The runner starts it before
# any key rotation, so it fails. After the runner, resume.py runs it again
# after a rotation, and there it must pass.
rotate_keys=false
for name in "${selected[@]}"; do
    if [[ $name == dynamic* ]]; then
        rotate_keys=true
    fi
done
if [ "$rotate_keys" = true ]; then
    jq '. + [{
        "test-name": "oidcc-server-rotate-keys",
        "variant": "*",
        "configuration-filename": "*",
        "current-block": "",
        "condition": "VerifyNewJwksHasNewSigningKey",
        "expected-result": "failure",
        "comment": "The runner starts the module before any key rotation. run.sh runs it again after a rotation."
    }]' "$expected_failures" > "$work/expected-failures.tmp"
    mv "$work/expected-failures.tmp" "$expected_failures"
fi

if [ "$remote" = false ]; then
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
fi

env "${runner_env[@]}" uv run --only-group conformance python "$CACHE/run-test-plan.py" \
    --expected-failures-file "$expected_failures" \
    --expected-skips-file "$expected_skips" \
    --export-dir results \
    --verbose \
    "${plan_arguments[@]}" | tee "$work/runner.log"

if [ "$rotate_keys" = false ]; then
    exit 0
fi

# Without the entry above, only rotate-keys needs attention in the plans.
mapfile -t plan_ids < <(grep -o 'plan-detail.html?plan=[A-Za-z0-9]*' "$work/runner.log" |
    cut -d= -f2 | awk '!seen[$0]++')
failed=false
for id in "${plan_ids[@]}"; do
    run_resume --plan "$id" || failed=true
done
if [ "$failed" = true ]; then
    exit 1
fi
