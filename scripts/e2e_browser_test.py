#!/usr/bin/env -S uv run
# /// script
# requires-python = ">=3.12"
# dependencies = ["playwright"]
# ///
"""
Browser diagnostic test for frontend.
Captures screenshots, console errors, and network activity.
"""

import asyncio
import os
from pathlib import Path

from playwright.async_api import Page, async_playwright

OUTPUT_DIR = Path("/tmp/opencode/e2e-tests")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

BASE_URL = os.getenv("TEST_BASE_URL", "http://localhost:8080")


async def diagnose(page: Page) -> dict:
    """Capture page state, errors, and screenshots."""
    result = {
        "url": "",
        "title": "",
        "console_logs": [],
        "console_errors": [],
        "network_requests": [],
        "network_errors": [],
        "page_errors": [],
        "screenshot": None,
        "html_length": 0,
        "visible_text": "",
        "script_tags": [],
        "viewport": {"width": 1280, "height": 720},
    }

    # Set up console listener
    def on_console(msg):
        log_entry = {"type": msg.type, "text": msg.text, "location": msg.location}
        result["console_logs"].append(log_entry)
        if msg.type == "error":
            result["console_errors"].append(log_entry)
            print(f"Console error: {msg.text}")

    page.on("console", on_console)

    # Set up page error listener
    def on_page_error(error):
        result["page_errors"].append({"message": str(error), "stack": error.stack})
        print(f"Page error: {error}")

    page.on("pageerror", on_page_error)

    # Set up network listener
    def on_request(request):
        result["network_requests"].append(
            {
                "url": request.url,
                "method": request.method,
                "type": request.resource_type,
            }
        )

    def on_response(response):
        if response.status >= 400:
            result["network_errors"].append(
                {"url": response.url, "status": response.status}
            )
            print(f"Network error: {response.url} ({response.status})")

    page.on("request", on_request)
    page.on("response", on_response)

    # Navigate to app
    result["url"] = BASE_URL + "/app"
    print(f"Navigating to {result['url']}...")
    try:
        await page.goto(result["url"], wait_until="domcontentloaded", timeout=30000)
    except Exception as e:
        print(f"Navigation error: {e}")
        raise

    result["title"] = await page.title()
    print(f"Page title: {result['title']}")

    # Wait for React hydration and API calls
    print("Waiting for hydration and data loading...")
    await page.wait_for_timeout(10000)

    # Get HTML content length
    html = await page.content()
    result["html_length"] = len(html)
    print(f"HTML content length: {result['html_length']} chars")

    # Take screenshot
    screenshot_path = OUTPUT_DIR / "app-screenshot.png"
    await page.screenshot(path=str(screenshot_path), full_page=True)
    result["screenshot"] = str(screenshot_path)
    print(f"Screenshot saved to: {screenshot_path}")

    # Get visible text content
    result["visible_text"] = await page.evaluate("document.body.innerText")
    print(f"Visible text length: {len(result['visible_text'])} chars")
    if result["visible_text"]:
        print(f"Visible text (first 300 chars): {result['visible_text'][:300]}")

    # Get script tags
    result["script_tags"] = await page.evaluate("""
        () => Array.from(document.querySelectorAll('script')).map(s => ({
            src: s.src || '(inline)',
            type: s.type || '(none)',
            async: s.async,
            defer: s.defer,
        }))
    """)
    print(f"Script tags: {len(result['script_tags'])}")
    for script in result["script_tags"][:5]:
        print(f"  - {script['src']}")

    # Check for specific elements
    checks = {
        "has_app_shell": await page.query_selector(".app-shell") is not None,
        "has_heading": await page.query_selector("h1, h2, h3") is not None,
        "has_input": await page.query_selector("input, textarea") is not None,
        "has_button": await page.query_selector("button") is not None,
        "has_root": await page.query_selector("#root, #app, [data-reactroot]")
        is not None,
        "has_empty_state": await page.query_selector(".empty-state") is not None,
        "has_launchpad": await page.query_selector(".launchpad") is not None,
        "has_body_children": await page.evaluate("document.body.children.length > 0")
        is True,
    }
    result["element_checks"] = checks
    print(f"Element checks: {checks}")

    # Check for SSR errors in the HTML
    if "window is not defined" in html or "ReferenceError" in html:
        result["ssr_error_detected"] = True
        print("⚠️ SSR error detected in HTML!")
    else:
        result["ssr_error_detected"] = False

    # Try to evaluate JavaScript
    try:
        js_works = await page.evaluate("typeof window !== 'undefined'")
        result["javascript_works"] = js_works
        print(f"JavaScript works: {js_works}")
    except Exception as e:  # noqa: BLE001 - diagnostic script: report and continue
        result["javascript_works"] = False
        print(f"JavaScript evaluation failed: {e}")

    # Check if React is loaded
    try:
        react_loaded = await page.evaluate("typeof React !== 'undefined'")
        result["react_loaded"] = react_loaded
        print(f"React loaded: {react_loaded}")
    except Exception as e:  # noqa: BLE001 - diagnostic script: report and continue
        result["react_loaded"] = False
        print(f"React check failed: {e}")

    # Get network summary
    print(f"\nNetwork requests: {len(result['network_requests'])}")
    js_requests = [r for r in result["network_requests"] if r["type"] == "script"]
    print(f"  Script requests: {len(js_requests)}")
    for req in js_requests[:5]:
        print(f"    - {req['url']}")

    return result


async def main():
    print("=" * 60)
    print("Browser Diagnostic Test")
    print("=" * 60)
    print(f"Target: {BASE_URL}")
    print(f"Output: {OUTPUT_DIR}")
    print()

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True, args=["--no-sandbox"])
        context = await browser.new_context(
            viewport={"width": 1280, "height": 720},
        )
        page = await context.new_page()

        try:
            result = await diagnose(page)
        except Exception as e:  # noqa: BLE001 - diagnostic script: report and continue
            print(f"❌ Test failed: {e}")
            import traceback

            result = {"error": str(e), "traceback": traceback.format_exc()}
        finally:
            await browser.close()

    # Print summary
    print()
    print("=" * 60)
    print("DIAGNOSTIC SUMMARY")
    print("=" * 60)
    print(f"URL: {result.get('url', 'N/A')}")
    print(f"Title: {result.get('title', 'N/A')}")
    print(f"HTML length: {result.get('html_length', 'N/A')} chars")
    print(f"Screenshot: {result.get('screenshot', 'N/A')}")
    print(f"\nConsole logs: {len(result.get('console_logs', []))}")
    for log in result.get("console_logs", [])[:10]:  # Show first 10
        print(f"  [{log['type']}] {log['text'][:200]}")
    print(f"\nConsole errors: {len(result.get('console_errors', []))}")
    for err in result.get("console_errors", []):
        print(f"  - {err['text']}")
    print(f"\nPage errors: {len(result.get('page_errors', []))}")
    for err in result.get("page_errors", []):
        print(f"  - {err['message']}")
    print(f"\nNetwork errors: {len(result.get('network_errors', []))}")
    for err in result.get("network_errors", []):
        print(f"  - {err['url']} ({err['status']})")
    print(f"\nElement checks: {result.get('element_checks', 'N/A')}")
    print(f"JavaScript works: {result.get('javascript_works', 'N/A')}")
    print(f"React loaded: {result.get('react_loaded', 'N/A')}")
    print(f"SSR error in HTML: {result.get('ssr_error_detected', False)}")

    # Save JSON result
    import json

    # Convert non-serializable objects
    serializable = {}
    for k, v in result.items():
        if k in ["screenshot"]:
            serializable[k] = str(v)
        elif isinstance(v, (str, int, bool, dict, list)):
            serializable[k] = v
        else:
            serializable[k] = repr(v)

    result_path = OUTPUT_DIR / "diagnostic-result.json"
    with open(result_path, "w") as f:  # noqa: ASYNC230 - short write at script exit
        json.dump(serializable, f, indent=2, default=str)
    print(f"\nJSON result saved to: {result_path}")

    return result


if __name__ == "__main__":
    asyncio.run(main())
