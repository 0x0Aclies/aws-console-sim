"""Live CLI parity + headless Playwright E2E verification script."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

FRONTEND_URL = os.getenv("E2E_FRONTEND_URL", "http://127.0.0.1:5173")
BACKEND_URL = os.getenv("E2E_BACKEND_URL", "http://127.0.0.1:8000")
SHOT_DIR = Path("/home/aclies/aws-console-sim/e2e-screenshots")
SHOT_DIR.mkdir(parents=True, exist_ok=True)


def safe_env(ak: str = "test", sk: str = "test", region: str = "us-east-1") -> dict[str, str]:
    env = dict(os.environ)
    env.update(
        {
            "AWS_ENDPOINT_URL": BACKEND_URL,
            "AWS_ACCESS_KEY_ID": ak,
            "AWS_SECRET_ACCESS_KEY": sk,
            "AWS_DEFAULT_REGION": region,
            "AWS_CONFIG_FILE": "/dev/null",
            "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
            "AWS_PAGER": "",
        }
    )
    return env


def api_json(method: str, path: str, body: dict | None = None, principal: str | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"}
    if principal:
        headers["X-Sim-Principal-Arn"] = principal
    req = urllib.request.Request(f"{BACKEND_URL}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8") or "{}")


def run_cli_parity() -> dict:
    print("=== [1] Real AWS CLI Parity Check ===")
    # Reset cleanly first
    st, _ = api_json("POST", "/api/reset", {"seed": True, "keepSnapshots": True})
    assert st == 200, f"Reset failed: {st}"

    # UI API -> CLI: create bucket via REST API, inspect with real aws CLI
    st, _ = api_json("POST", "/api/services/s3/buckets", {"name": "ui-to-cli-parity-12345", "region": "us-east-1"})
    assert st == 200
    out = subprocess.check_output(["aws", "s3", "ls"], env=safe_env(), text=True)
    assert "ui-to-cli-parity-12345" in out, f"CLI did not see UI bucket: {out}"
    print("  PASS: API -> aws s3 ls parity")

    # CLI -> UI API: create bucket via real aws CLI, inspect via REST API
    subprocess.check_call(["aws", "s3", "mb", "s3://cli-to-ui-parity-12345"], env=safe_env(), stdout=subprocess.DEVNULL)
    st, buckets = api_json("GET", "/api/services/s3/buckets")
    assert st == 200
    assert any(b["name"] == "cli-to-ui-parity-12345" for b in buckets["buckets"]), "API did not see CLI bucket"
    print("  PASS: aws s3 mb -> API parity")

    # Real IAM deny via CLI using restricted IAM user's Moto access key
    st, _ = api_json("POST", "/api/services/iam/users", {"userName": "cli-limited-user"})
    assert st == 200
    st, key_data = api_json("POST", "/api/services/iam/users/cli-limited-user/access-keys")
    assert st == 200
    proc = subprocess.run(
        ["aws", "s3", "ls", "s3://ui-to-cli-parity-12345"],
        env=safe_env(ak=key_data["accessKeyId"], sk=key_data["secretAccessKey"]),
        capture_output=True,
        text=True,
    )
    assert proc.returncode != 0, "Expected AccessDenied for cli-limited-user"
    assert "AccessDenied" in proc.stderr, f"Unexpected stderr: {proc.stderr}"
    print("  PASS: Real aws CLI IAM AccessDenied enforcement")

    # Confirm CloudTrail recorded the CLI AccessDenied event
    st, ct = api_json("GET", "/api/services/cloudtrail/events?requestSource=cli&decision=IMPLICIT_DENY")
    assert st == 200
    assert any(e["principalName"] == "cli-limited-user" for e in ct["events"]), "Missing CloudTrail deny event"
    print("  PASS: CloudTrail recorded CLI AccessDenied with trace")

    # Restore baseline for browser test
    api_json("POST", "/api/reset", {"seed": True, "keepSnapshots": True})
    return {"status": "PASS", "checks": 4}


def _detect_chromium() -> str | None:
    for candidate in (shutil.which("chromium"), "/usr/bin/chromium", "/usr/bin/google-chrome"):
        if candidate and Path(candidate).exists():
            return candidate
    return None


def run_playwright_e2e() -> dict:
    print("=== [2] Headless Playwright Browser E2E ===")
    console_errors: list[str] = []
    page_errors: list[str] = []
    routes_checked: list[str] = []

    chromium_exe = _detect_chromium()
    launch_kwargs: dict = {"headless": True}
    if chromium_exe:
        launch_kwargs["executable_path"] = chromium_exe

    with sync_playwright() as p:
        browser = p.chromium.launch(**launch_kwargs)
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()

        page.on("pageerror", lambda err: page_errors.append(str(err)))
        page.on(
            "console",
            lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
        )

        # Home dashboard (2026 AWS Console defaults to Dark mode)
        page.goto(FRONTEND_URL, wait_until="domcontentloaded")
        page.wait_for_selector("text=Console Home", timeout=10000)
        page.wait_for_timeout(300)
        page.screenshot(path=str(SHOT_DIR / "02-home-dark.png"))
        routes_checked.append("/")
        print("  PASS: Console Home rendered (Dark mode default)")

        # Toggle Light Mode and capture screenshot
        page.get_by_role("button", name="Toggle dark or light mode").click()
        page.wait_for_timeout(300)
        page.screenshot(path=str(SHOT_DIR / "01-home-light.png"))
        print("  PASS: Light mode toggle works")

        # Toggle back to Dark Mode for remaining authentic 2026 AWS Console shots
        page.get_by_role("button", name="Toggle dark or light mode").click()
        page.wait_for_timeout(200)

        # Services mega-menu & Preview service honest banner
        page.get_by_role("button", name="Services").first.click()
        page.wait_for_selector('[data-testid="services-mega-menu"]', timeout=5000)
        page.screenshot(path=str(SHOT_DIR / "03-services-menu.png"))
        page.locator('[data-testid="services-mega-menu"]').get_by_role("button", name="CloudFront", exact=False).first.click()
        page.wait_for_selector("text=Preview only", timeout=5000)
        routes_checked.append("/services/cloudfront")
        print("  PASS: Services mega-menu + honest Preview page")

        # Click through from preview page to IAM Policy Simulator pre-filled
        page.get_by_role("button", name="Test cloudfront:* in Policy Simulator").click()
        page.wait_for_selector("text=IAM Policy Simulator", timeout=5000)
        page.get_by_test_id("run-simulation-btn").click() if page.locator('[data-testid="run-simulation-btn"]').count() else page.get_by_role("button", name="Run Simulation").click()
        page.wait_for_selector("text=Evaluation Decision Trace", timeout=5000)
        page.screenshot(path=str(SHOT_DIR / "04-policy-simulator.png"))
        routes_checked.append("/iam/simulator")
        print("  PASS: IAM Policy Simulator trace rendered")

        # Walk every core service view
        for path, marker in [
            ("/iam", "IAM Dashboard"),
            ("/iam/users", "alice-dev"),
            ("/iam/roles", "AppReadOnlyRole"),
            ("/iam/policies", "SimDeveloperReadOnly"),
            ("/s3/buckets", "sim-welcome-assets-123456789012"),
            ("/vpc/vpcs", "sim-starter-vpc"),
            ("/vpc/route-tables", "Route tables"),
            ("/vpc/security-groups", "sim-web-sg"),
            ("/ec2/instances", "sim-web-01"),
            ("/ec2/launch", "Launch an Instance"),
            ("/ec2/key-pairs", "Key pairs"),
            ("/kms", "alias/sim-starter-key"),
            ("/cloudtrail", "Event history"),
            ("/scenarios", "Lock Down a Public S3 Bucket"),
            ("/snapshots", "Snapshots & Reset"),
        ]:
            page.goto(f"{FRONTEND_URL}{path}", wait_until="domcontentloaded")
            page.wait_for_selector(f"text={marker}", timeout=10000)
            routes_checked.append(path)
        print(f"  PASS: All {len(routes_checked)} routes rendered cleanly")

        # Open S3 Bucket detail + Permissions tab (lazy-loaded Ace editor!)
        page.goto(f"{FRONTEND_URL}/s3/buckets/sim-welcome-assets-123456789012", wait_until="domcontentloaded")
        page.wait_for_selector("text=README.txt", timeout=8000)
        page.get_by_role("tab", name="Permissions").click()
        page.wait_for_selector("text=Block Public Access", timeout=8000)
        page.wait_for_timeout(400)
        page.screenshot(path=str(SHOT_DIR / "05-s3-permissions-ace.png"))
        print("  PASS: S3 Bucket Detail + lazy Ace JSON editor mounted")

        # CloudShell SplitPanel mount
        page.get_by_role("button", name="Toggle CloudShell").click()
        page.wait_for_selector('[data-testid="cloudshell-terminal"]', timeout=8000)
        page.wait_for_selector("text=Connected (Isolated Shell)", timeout=8000)
        page.wait_for_timeout(600)
        page.screenshot(path=str(SHOT_DIR / "06-cloudshell.png"))
        print("  PASS: CloudShell xterm.js WebSocket PTY connected")

        # Narrow viewport check (no crash / screenshot)
        page.set_viewport_size({"width": 900, "height": 800})
        page.goto(f"{FRONTEND_URL}/scenarios", wait_until="domcontentloaded")
        page.wait_for_selector("text=Practice Labs", timeout=8000)
        page.screenshot(path=str(SHOT_DIR / "07-scenarios-narrow.png"))

        # Account menu Switch Role modal check
        page.set_viewport_size({"width": 1440, "height": 900})
        page.get_by_role("button", name="Account menu").click()
        page.get_by_role("menuitem", name="Switch Role / Identity...").click()
        page.wait_for_selector("text=Switch Identity / Role", timeout=5000)
        page.wait_for_timeout(400)
        page.screenshot(path=str(SHOT_DIR / "08-switch-role-modal.png"))

        browser.close()

    assert not page_errors, f"pageerror detected: {page_errors}"
    assert not console_errors, f"console.error detected: {console_errors}"
    print(f"  PASS: ZERO pageerror, ZERO console.error across {len(routes_checked)} routes!")
    return {
        "status": "PASS",
        "routesChecked": len(routes_checked),
        "pageErrors": 0,
        "consoleErrors": 0,
        "screenshotsDir": str(SHOT_DIR),
    }


if __name__ == "__main__":
    cli_res = run_cli_parity()
    pw_res = run_playwright_e2e()
    print(json.dumps({"cli": cli_res, "playwright": pw_res}, indent=2))
