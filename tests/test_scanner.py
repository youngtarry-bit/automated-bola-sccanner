"""
Regression tests: the scanner must flag exactly the planted BOLA flaws in VulnShop
and must not flag the secure endpoint. Starts VulnShop on a random local port.
"""
import json, pathlib, sys, threading
import pytest
from werkzeug.serving import make_server

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scanner"))
sys.path.insert(0, str(ROOT / "shop"))

from app import app          # noqa: E402  (VulnShop)
from bola_scan import Scanner  # noqa: E402

EXPECTED_VULNERABLE = {"Read order", "Modify order", "Order invoice", "User profile"}


@pytest.fixture(scope="module")
def results():
    server = make_server("127.0.0.1", 0, app)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    cfg = json.load(open(ROOT / "targets" / "shop.json"))
    cfg["base_url"] = f"http://127.0.0.1:{server.server_port}"
    scanner = Scanner(cfg)
    yield scanner.run()
    server.shutdown()


def verdicts(results, endpoint):
    return {r["verdict"] for r in results if r["endpoint"] == endpoint}


def test_flags_every_planted_flaw(results):
    flagged = {r["endpoint"] for r in results if r["verdict"] == "VULNERABLE"}
    assert flagged == EXPECTED_VULNERABLE


def test_secure_endpoint_not_flagged(results):
    assert verdicts(results, "Read address") == {"SAFE"}


def test_both_directions_tested(results):
    pairs = {(r["attacker"], r["victim"]) for r in results if r["endpoint"] == "Read order"}
    assert pairs == {("alice", "bob"), ("bob", "alice")}


def test_write_bola_confirmed_by_persistence(results):
    writes = [r for r in results if r["endpoint"] == "Modify order"]
    assert writes and all(r["verdict"] == "VULNERABLE" for r in writes)
    assert all("persisted" in r["detail"] for r in writes)


def test_no_missing_authentication(results):
    assert not [r for r in results if r["verdict"] == "NO-AUTH"]


def test_destructive_methods_skipped_by_default(results):
    assert not [r for r in results if r["method"] == "DELETE"]


def test_openapi_import_reproduces_scan(results):
    """Config generated from the OpenAPI spec must find the same flaws as the hand-written one."""
    from openapi_import import build, load
    spec = load(str(ROOT / "targets" / "shop.openapi.json"))
    cfg, skipped = build(spec, "http://x", "id", {"/api/users": "/api/me"})
    assert not skipped
    hand = json.load(open(ROOT / "targets" / "shop.json"))
    key = lambda e: (e["method"], e["path"], e["ids_from"])
    assert {key(e) for e in cfg["endpoints"]} == {key(e) for e in hand["endpoints"]}
    put = next(e for e in cfg["endpoints"] if e["method"] == "PUT")
    assert put["body"] == {"shipping_address": "{MARKER}"} and put["verify_path"] == "/api/orders/{id}"
