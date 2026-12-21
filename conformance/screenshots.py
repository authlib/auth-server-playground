"""Add screenshots to the modules of a plan that need a review.

The scripted browser of the suite saves the HTML of a page, not an image.
For each REVIEW module, this script renders this HTML in Chromium, and uploads
the screenshot to the log of the module. Then it exports the plan.
"""

import argparse
import asyncio
import base64
import os
import re
import sys
from pathlib import Path

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import async_playwright
from resume import get_plan

from conformance import Conformance

# The suite takes at most two images per test, of at most 500 KB each.
MAX_IMAGES = 2
MAX_IMAGE_SIZE = 500_000
XML_DECLARATION = re.compile(r"^\s*<\?xml[^>]*\?>\s*")
DOCTYPE = re.compile(r"^\s*<!doctype", re.IGNORECASE)
HEAD = re.compile(r"<head(?:\s[^>]*)?>", re.IGNORECASE)


class ScreenshotError(Exception):
    """A screenshot that must not go to the suite."""


def prepare(html, base_url):
    """Return the page as the playground serves it, with its URLs on base_url.

    The suite saves the page as XHTML, without a doctype. Without one,
    Chromium would render the page in quirks mode.
    """
    html = XML_DECLARATION.sub("", html, count=1)
    base = f'<base href="{base_url}"/>'
    match = HEAD.search(html)
    if match:
        html = html[: match.end()] + base + html[match.end() :]
    else:
        html = base + html
    if not DOCTYPE.match(html):
        html = "<!DOCTYPE html>\n" + html
    return html


async def render(page, html, base_url):
    """Return the screenshot of the page as a data URI."""
    failures = []

    def on_failure(request):
        failures.append(request.url)

    def on_response(response):
        if response.status >= 400:
            failures.append(response.url)

    page.on("requestfailed", on_failure)
    page.on("response", on_response)
    try:
        await page.set_content(prepare(html, base_url), wait_until="networkidle")
    finally:
        page.remove_listener("requestfailed", on_failure)
        page.remove_listener("response", on_response)
    if failures:
        raise ScreenshotError(f"These resources did not load: {', '.join(failures)}")

    image = await page.screenshot(full_page=True, type="png")
    media_type = "image/png"
    if len(image) > MAX_IMAGE_SIZE:
        image = await page.screenshot(full_page=True, type="jpeg", quality=80)
        media_type = "image/jpeg"
    if len(image) > MAX_IMAGE_SIZE:
        raise ScreenshotError(f"The screenshot takes {len(image)} bytes.")
    return f"data:{media_type};base64,{base64.b64encode(image).decode()}"


async def upload(conformance, test_id, data_uri, description):
    response = await conformance.httpclient.post(
        f"{conformance.api_url_base}api/log/{test_id}/images",
        params={"description": description},
        content=data_uri,
        headers={"Content-Type": "text/plain"},
    )
    if response.status_code != 200:
        raise ScreenshotError(
            f"The upload failed: HTTP {response.status_code} {response.text}"
        )


async def add_screenshots(conformance, page, test_id, base_url):
    """Upload the missing screenshots of a module. Return how many it uploaded.

    The images go in the order of the pages, so the images already in the log
    are those of the first pages.
    """
    logs = await conformance.get_test_log(test_id)
    done = sum("img" in entry for entry in logs)
    sources = [
        entry
        for entry in logs
        if entry.get("result") == "REVIEW" and entry.get("page_source")
    ]
    if len(sources) > MAX_IMAGES:
        print(f"{test_id}: {len(sources)} pages, only the first two get a screenshot.")
    missing = sources[done:MAX_IMAGES]
    images = [await render(page, entry["page_source"], base_url) for entry in missing]
    for entry, data_uri in zip(missing, images, strict=True):
        description = f"Rendered from the page source of: {entry.get('msg', '')}"
        await upload(conformance, test_id, data_uri, description)
    return len(images)


async def screenshots(args, conformance, server, dev_mode):
    plan = await get_plan(conformance, args.plan)
    if plan.get("immutable"):
        raise SystemExit("The plan is published and takes no more images.")

    modules = [
        module
        for module in plan["modules"]
        if module.get("result") == "REVIEW" and module.get("instances")
    ]
    uploaded = 0
    failed = False
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch()
        # The local suite has a self-signed certificate, for example for the
        # logo_uri of a client.
        page = await browser.new_page(
            viewport={"width": 1280, "height": 800},
            color_scheme="light",
            java_script_enabled=False,
            ignore_https_errors=dev_mode,
        )
        for module in modules:
            test_id = module["instances"][-1]
            label = f"{module['testModule']} {test_id}"
            try:
                count = await add_screenshots(conformance, page, test_id, args.base_url)
            except (ScreenshotError, PlaywrightError) as error:
                print(f"{label}: no screenshot added. {error}")
                failed = True
                continue
            print(f"{label}: {count} screenshots added")
            uploaded += count
        await browser.close()

    print(f"{uploaded} screenshots added to {server}plan-detail.html?plan={args.plan}")
    if args.export_dir and uploaded:
        Path(args.export_dir).mkdir(parents=True, exist_ok=True)
        await conformance.exporthtml(args.plan, args.export_dir)
    return 1 if failed else 0


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, help="Plan id in the suite")
    parser.add_argument(
        "--base-url", required=True, help="URL of the playground, for the styles"
    )
    parser.add_argument("--export-dir", help="Folder for the plan export")
    args = parser.parse_args()

    server = os.environ["CONFORMANCE_SERVER"]
    if not server.endswith("/"):
        server += "/"
    if not args.base_url.endswith("/"):
        args.base_url += "/"
    dev_mode = "CONFORMANCE_DEV_MODE" in os.environ
    token = None if dev_mode else os.environ.get("CONFORMANCE_TOKEN")
    conformance = Conformance(server, token, verify_ssl=not dev_mode)
    try:
        return await screenshots(args, conformance, server, dev_mode)
    finally:
        await conformance.close_client()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
