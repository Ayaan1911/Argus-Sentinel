"""Capture current UI from real Juice Shop scans for README evidence."""
import json
import re
import time
import urllib.request
from pathlib import Path
from PIL import Image
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs/screenshots"
API = "http://localhost:8000"
UI = "http://localhost:5173"
KEY = next(line.partition("=")[2] for line in (ROOT / ".env").read_text().splitlines() if line.startswith("API_KEY="))

def api(path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, headers={"X-API-Key": KEY, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as response:
        return json.load(response)

def wait_ready():
    for _ in range(100):
        try:
            state = api("/health")
            with urllib.request.urlopen(UI, timeout=5) as response:
                if state["database"] == "connected" and state["redis"] == "connected" and response.status == 200:
                    return
        except (OSError, KeyError):
            pass
        time.sleep(3)
    raise TimeoutError("Stack did not become ready")

def wait_scan(scan_id):
    for _ in range(180):
        state = api(f"/api/v1/scans/{scan_id}/status")
        if state["status"] == "completed":
            return
        if state["status"] == "failed":
            raise RuntimeError(f"Scan failed: {state['stage_status']}")
        time.sleep(5)
    raise TimeoutError("Scan did not complete in 15 minutes")

def shot(page, name, full=False):
    path = OUT / name
    page.screenshot(path=str(path), type="jpeg", quality=82, full_page=full, animations="disabled")
    assert path.stat().st_size > 10000, name

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    wait_ready()
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.goto(UI, wait_until="networkidle")
        shot(page, "landing.jpg")
        page.goto(UI + "/scan/new", wait_until="networkidle")
        page.locator("#scan-target").fill("juice-shop")
        shot(page, "scan-form.jpg")
        page.get_by_role("button", name="Launch scan").click()
        page.wait_for_url(re.compile(r"/scan/[0-9a-f-]{36}$"), timeout=30000)
        first_id = page.url.rsplit("/", 1)[-1]
        page.get_by_text("Scan in Progress").wait_for(timeout=30000)
        shot(page, "scan-progress.jpg")
        wait_scan(first_id)
        page.get_by_text("Findings", exact=True).first.wait_for(timeout=30000)
        page.wait_for_timeout(1000)
        shot(page, "scan-detail.jpg")
        findings = api(f"/api/v1/findings/scan/{first_id}?limit=50")
        assert findings, "Completed scan has no findings"
        finding = max(findings, key=lambda row: row["final_risk_score"])
        page.goto(UI + f"/scan/{first_id}/finding/{finding['id']}", wait_until="networkidle")
        page.get_by_role("tab", name="Student").click()
        shot(page, "persona-student.jpg", full=True)
        page.get_by_role("tab", name="Pentester").click()
        shot(page, "persona-pentester.jpg", full=True)
        with Image.open(OUT / "scan-form.jpg") as form, Image.open(OUT / "scan-progress.jpg") as progress, Image.open(OUT / "scan-detail.jpg") as report:
            frames = [image.convert("RGB").resize((960, 600)) for image in (form, progress, report)]
            frames[0].save(OUT / "scan-flow.gif", save_all=True, append_images=frames[1:], duration=[1800, 3000, 5000], loop=0, optimize=True)
        second = api("/api/v1/scans/", {"target": "juice-shop", "audience": "student", "force_rescan": True})
        assert second["id"] != first_id
        wait_scan(second["id"])
        diff = api(f"/api/v1/scans/{second['id']}/diff")
        assert diff["compared_to_scan_id"] == first_id
        page.goto(UI + f"/scan/{second['id']}", wait_until="networkidle")
        compare = page.get_by_role("button", name="Compare to previous scan")
        compare.wait_for(timeout=30000)
        compare.click()
        page.get_by_text("Loading comparison…").wait_for(state="hidden", timeout=30000)
        shot(page, "scan-diff.jpg")
        browser.close()
        print(f"Two completed Juice Shop scans; first findings={len(findings)}, diff={diff['summary']}")

if __name__ == "__main__":
    main()
