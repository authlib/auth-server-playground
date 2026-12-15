"""Run test modules again in an existing plan of the conformance suite.

Without a module, it runs again the modules that did not finish, and the
modules whose failures, warnings or skip are not expected. Then it prints the
modules of the plan that still need attention. It exports the plan when it ran
modules again.
"""

import argparse
import asyncio
import fnmatch
import json
import os
import re
import sys
from pathlib import Path

import httpx

from conformance import Conformance

SPEC = re.compile(r"^(?P<name>[^\[\]]+)(?P<variant>(?:\[[^=\[\]]+=[^\[\]]*\])*)$")
VARIANT_ITEM = re.compile(r"\[([^=\[\]]+)=([^\[\]]*)\]")
CLEAN_RESULTS = {"PASSED", "REVIEW"}
# Modules of a plan whose config has an alias share its callback URL.
PARALLEL_WITHOUT_ALIAS = 3
# This module reads the keys when it is created, and again when it starts.
ROTATE_KEYS = "oidcc-server-rotate-keys"


def parse_spec(spec):
    """Split `name[key=value]...` into a name and a variant."""
    match = SPEC.match(spec)
    if not match:
        raise ValueError(f"Not a module or plan: {spec!r}")
    return match["name"], dict(VARIANT_ITEM.findall(match["variant"]))


def matches(variant, expected):
    return all(variant.get(key) == value for key, value in expected.items())


def plan_short_name(plan, plans):
    """Return the run.sh name of the plan, or None."""
    for short_name, spec in plans.items():
        name, variant = parse_spec(spec)
        if name == plan["planName"] and variant == (plan.get("variant") or {}):
            return short_name
    return None


def load_expected(directory, short_name):
    if short_name is None:
        return []
    path = Path(directory) / f"{short_name}.json"
    if not path.exists():
        return []
    return json.loads(path.read_text())


def entries_for(expected, test_name, variant):
    return [
        entry
        for entry in expected
        if fnmatch.fnmatch(test_name, entry["test-name"])
        and (
            entry.get("variant") == "*" or matches(variant, entry.get("variant") or {})
        )
    ]


def unexpected_conditions(logs, entries):
    """Return the failures and warnings of a module log that no entry expects."""
    blocks = {}
    unexpected = []
    for log in logs:
        if log.get("startBlock") and log.get("src") == "-START-BLOCK-":
            blocks[log["blockId"]] = log["msg"]
            continue

        result = log.get("result")
        if result not in ("FAILURE", "WARNING"):
            continue

        block = blocks.get(log.get("blockId"), "") if "blockId" in log else ""
        if not any(
            entry["condition"] == log["src"]
            and entry["expected-result"] == result.lower()
            and entry["current-block"] in (block, "*")
            for entry in entries
        ):
            unexpected.append(f"{result} {log['src']}")
    return unexpected


def effective_variant(plan, module):
    """Return the variant of the plan, completed with the one of the module."""
    return {**(plan.get("variant") or {}), **(module.get("variant") or {})}


def module_label(plan, module):
    variant = "".join(
        f"[{key}={value}]"
        for key, value in sorted(effective_variant(plan, module).items())
    )
    return f"{module['testModule']}{variant}"


async def problems(conformance, plan, module, expected):
    """Return why a module of the plan needs attention, or an empty list."""
    if not module.get("instances"):
        return ["not run"]

    if module.get("status") != "FINISHED":
        return [module.get("status") or "not finished"]

    if module.get("result") in CLEAN_RESULTS:
        return []

    variant = effective_variant(plan, module)
    if module.get("result") == "SKIPPED":
        if entries_for(expected["skips"], module["testModule"], variant):
            return []
        return ["SKIPPED"]

    logs = await conformance.get_test_log(module["instances"][-1])
    return unexpected_conditions(
        logs, entries_for(expected["failures"], module["testModule"], variant)
    )


async def rotate_keys(admin_url):
    """Make the playground publish new signing keys."""
    async with httpx.AsyncClient() as client:
        response = await client.post(f"{admin_url}admin/api/keys/rotate", json={})
        response.raise_for_status()


async def run_module(conformance, server, admin_url, plan, module, limit):
    async with limit:
        label = module_label(plan, module)
        info = await conformance.create_test_from_plan_with_variant(
            plan["_id"], module["testModule"], module.get("variant")
        )
        module_id = info["id"]
        print(f"Running {label}: {server}log-detail.html?log={module_id}", flush=True)
        try:
            state = await conformance.wait_for_state(
                module_id, ["CONFIGURED", "WAITING", "FINISHED"]
            )
            # The rotate-keys module waits for a start after the key rotation.
            if state == "CONFIGURED" and module["testModule"] == ROTATE_KEYS:
                await rotate_keys(admin_url)
                await conformance.start_test(module_id)
            await conformance.wait_for_state(module_id, ["FINISHED"])
        except Exception as error:
            print(f"{label} did not finish: {error}", flush=True)


async def get_plan(conformance, plan_id):
    response = await conformance.httpclient.get(
        f"{conformance.api_url_base}api/plan/{plan_id}"
    )
    if response.status_code != 200:
        raise SystemExit(
            f"The suite has no plan {plan_id} (HTTP {response.status_code})."
        )
    return response.json()


def select(plan, specs):
    selected = []
    for spec in specs:
        name, variant = parse_spec(spec)
        found = [
            module
            for module in plan["modules"]
            if module["testModule"] == name
            and matches(effective_variant(plan, module), variant)
        ]
        if not found:
            raise SystemExit(f"The plan has no module {spec}.")
        selected.extend(module for module in found if module not in selected)
    return selected


async def resume(args, conformance, server):
    plan = await get_plan(conformance, args.plan)
    if plan.get("immutable"):
        raise SystemExit("The plan is published and takes no more runs.")

    short_name = plan_short_name(plan, dict(item.split("=", 1) for item in args.plans))
    if short_name is None:
        print(f"{plan['planName']} is not a plan of run.sh: no expected failures.")
    expected = {
        "failures": load_expected(args.expected_failures, short_name),
        "skips": load_expected(args.expected_skips, short_name),
    }

    if args.modules:
        selected = select(plan, args.modules)
    else:
        selected = [
            module
            for module in plan["modules"]
            if await problems(conformance, plan, module, expected)
        ]

    print(
        f"{len(selected)} modules to run again in {server}plan-detail.html?plan={args.plan}"
    )
    parallel = 1 if "alias" in (plan.get("config") or {}) else PARALLEL_WITHOUT_ALIAS
    limit = asyncio.Semaphore(parallel)
    others = [module for module in selected if module["testModule"] != ROTATE_KEYS]
    await asyncio.gather(
        *(
            run_module(conformance, server, args.admin_url, plan, module, limit)
            for module in others
        )
    )
    # A key rotation must not happen while other modules run.
    for module in selected:
        if module["testModule"] == ROTATE_KEYS:
            await run_module(conformance, server, args.admin_url, plan, module, limit)

    plan = await get_plan(conformance, args.plan)
    remaining = []
    for module in plan["modules"]:
        if reasons := await problems(conformance, plan, module, expected):
            remaining.append((module, reasons))

    # Without a new run, the last export of the plan is still current.
    if args.export_dir and selected:
        Path(args.export_dir).mkdir(parents=True, exist_ok=True)
        await conformance.exporthtml(args.plan, args.export_dir)

    if not remaining:
        print("Every module of the plan passed, or failed as expected.")
        return 0

    print(f"{len(remaining)} modules need attention:")
    for module, reasons in remaining:
        print(f"- {module_label(plan, module)}: {', '.join(reasons)}")
    return 1


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, help="Plan id in the suite")
    parser.add_argument(
        "--plans", nargs="*", default=[], help="run.sh plans, as name=spec"
    )
    parser.add_argument(
        "--expected-failures", required=True, help="Folder of expected failures"
    )
    parser.add_argument(
        "--expected-skips", required=True, help="Folder of expected skips"
    )
    parser.add_argument("--export-dir", help="Folder for the plan export")
    parser.add_argument(
        "--admin-url",
        required=True,
        help="URL of the playground, for its management API",
    )
    parser.add_argument("modules", nargs="*", help="Modules, as name[key=value]...")
    args = parser.parse_args()

    server = os.environ["CONFORMANCE_SERVER"]
    if not server.endswith("/"):
        server += "/"
    if not args.admin_url.endswith("/"):
        args.admin_url += "/"
    dev_mode = "CONFORMANCE_DEV_MODE" in os.environ
    token = None if dev_mode else os.environ.get("CONFORMANCE_TOKEN")
    conformance = Conformance(server, token, verify_ssl=not dev_mode)
    try:
        return await resume(args, conformance, server)
    finally:
        await conformance.close_client()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
