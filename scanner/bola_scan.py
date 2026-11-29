
#!/usr/bin/env python3
"""
bola_scan - automated BOLA / IDOR tester for REST APIs.

Method (two-account differential testing):
  1. Log in as every configured user.
  2. Harvest each user's object IDs from a list endpoint.
  3. Owner fetches their own object (baseline).
  4. Other user requests that object using their own token.
  5. Compare responses or verify whether a write persisted.
  6. Test whether the endpoint works without authentication.

Only run against systems you own or are authorised to test.
"""

import argparse
import itertools
import json
import sys
import uuid

import requests

MARKER = "BOLA-" + uuid.uuid4().hex[:8]
WRITE = {"PUT", "PATCH", "POST"}


def sub(obj, mapping):
    """Replace placeholders inside nested JSON."""
    if isinstance(obj, str):
        for k, v in mapping.items():
            obj = obj.replace("{" + k + "}", v)
        return obj

    if isinstance(obj, dict):
        return {k: sub(v, mapping) for k, v in obj.items()}

    if isinstance(obj, list):
        return [sub(v, mapping) for v in obj]

    return obj


def same_data(a, b):
    try:
        return a.json() == b.json()
    except ValueError:
        return a.text.strip() == b.text.strip()


class Scanner:
    def __init__(self, cfg, allow_destructive=False, timeout=10):
        self.cfg = cfg
        self.timeout = timeout
        self.base = cfg["base_url"].rstrip("/")
        self.allow_destructive = allow_destructive
        self.tokens = {}
        self.findings = []
        self.results = []

    def req(self, method, path, user=None, body=None):
        headers = {}

        if user:
            headers["Authorization"] = f"Bearer {self.tokens[user]}"

        return requests.request(
            method,
            self.base + path,
            headers=headers,
            json=body,
            timeout=self.timeout
        )

    def login(self):
        lg = self.cfg["login"]

        for name, creds in self.cfg["users"].items():
            r = requests.post(
                self.base + lg["path"],
                json=creds,
                timeout=self.timeout
            )

            r.raise_for_status()
            self.tokens[name] = r.json()[lg["token_field"]]

    def render_path(self, ep, template, oid):
        """Replace the configured ID placeholder in an endpoint path."""
        placeholder = ep.get("id_param", "id")
        return template.replace("{" + placeholder + "}", str(oid))

    def harvest_ids(self, user, ep):
        """Get object IDs, including IDs inside nested response fields."""
        r = self.req("GET", ep["ids_from"], user)

        if not r.ok:
            return []

        data = r.json()

        list_path = ep.get("list_path")

        if list_path:
            for key in list_path.split("."):
                if not isinstance(data, dict) or key not in data:
                    return []

                data = data[key]

        rows = data if isinstance(data, list) else [data]

        return [
            str(x[ep["id_field"]])
            for x in rows
            if isinstance(x, dict) and ep["id_field"] in x
        ]

    def record(self, ep, attacker, victim, oid, verdict, detail):
        path = self.render_path(ep, ep["path"], oid)

        row = {
            "endpoint": ep["name"],
            "method": ep["method"].upper(),
            "path": path,
            "attacker": attacker,
            "victim": victim,
            "verdict": verdict,
            "detail": detail
        }

        self.results.append(row)

        if verdict in ("VULNERABLE", "NO-AUTH"):
            self.findings.append(row)

    def test_endpoint(self, ep):
        method = ep["method"].upper()

        if method == "DELETE" and not self.allow_destructive:
            return

        owned = {
            user: self.harvest_ids(user, ep)
            for user in self.tokens
        }

        for victim, attacker in itertools.permutations(self.tokens, 2):

            for oid in owned[victim]:

                if oid in owned[attacker]:
                    continue

                path = self.render_path(ep, ep["path"], oid)

                verify_template = ep.get("verify_path", ep["path"])
                verify = self.render_path(ep, verify_template, oid)

                body = (
                    sub(ep.get("body"), {"MARKER": MARKER})
                    if ep.get("body")
                    else None
                )

                # Baseline: owner must access their own object.
                baseline_path = verify if method in WRITE else path

                base = self.req("GET", baseline_path, victim)

                if not base.ok:
                    self.record(
                        ep, attacker, victim, oid,
                        "SKIPPED",
                        f"owner baseline HTTP {base.status_code}"
                    )
                    continue

                # Control: request without authentication.
                anon = self.req(method, path, None, None)

                if anon.ok:
                    self.record(
                        ep, "(anonymous)", victim, oid,
                        "NO-AUTH",
                        f"HTTP {anon.status_code} without token"
                    )

                # Attack: another user accesses the victim's object.
                r = self.req(method, path, attacker, body)

                if not r.ok:
                    self.record(
                        ep, attacker, victim, oid,
                        "SAFE",
                        f"HTTP {r.status_code}"
                    )
                    continue

                if method in WRITE:

                    # Check whether the marker persisted.
                    verify_response = self.req("GET", verify, victim)
                    ok = MARKER in verify_response.text

                    self.record(
                        ep,
                        attacker,
                        victim,
                        oid,
                        "VULNERABLE" if ok else "SUSPECT",
                        "write persisted on victim's object"
                        if ok else
                        f"HTTP {r.status_code} but change not observed"
                    )

                else:

                    # Compare attack response with owner's baseline.
                    ok = same_data(r, base)

                    self.record(
                        ep,
                        attacker,
                        victim,
                        oid,
                        "VULNERABLE" if ok else "SUSPECT",
                        f"HTTP {r.status_code}, victim's data returned"
                        if ok else
                        f"HTTP {r.status_code}, body differs from owner's view"
                    )

    def run(self):
        self.login()

        for ep in self.cfg["endpoints"]:
            self.test_endpoint(ep)

        return self.results


def main():
    ap = argparse.ArgumentParser(description="Automated BOLA tester")

    ap.add_argument("config")
    ap.add_argument("--json", help="write full results to this file")
    ap.add_argument(
        "--allow-destructive",
        action="store_true",
        help="also test DELETE endpoints"
    )

    args = ap.parse_args()

    with open(args.config, encoding="utf-8") as f:
        config = json.load(f)

    scanner = Scanner(config, args.allow_destructive)
    results = scanner.run()

    print(
        f"{'VERDICT':<11}"
        f"{'ENDPOINT':<20}"
        f"{'REQUEST':<55}"
        f"{'ATTACKER→VICTIM':<22}"
        f"DETAIL"
    )

    for row in results:
        print(
            f"{row['verdict']:<11}"
            f"{row['endpoint']:<20}"
            f"{row['method'] + ' ' + row['path']:<55}"
            f"{row['attacker'] + '→' + row['victim']:<22}"
            f"{row['detail']}"
        )

    endpoints = {
        (f["method"], f["endpoint"])
        for f in scanner.findings
    }

    print(
        f"\n{len(scanner.findings)} finding(s) "
        f"across {len(endpoints)} endpoint(s)."
    )

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)

    sys.exit(1 if scanner.findings else 0)


if __name__ == "__main__":
    main()

