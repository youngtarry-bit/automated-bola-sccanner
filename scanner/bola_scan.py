#!/usr/bin/env python3
"""
bola_scan - automated BOLA / IDOR tester for REST APIs.

Method (two-account differential testing):
  1. Log in as every configured user.
  2. For each endpoint template (/orders/{id}), harvest each user's own object IDs
     from a "list" endpoint.
  3. Baseline: the owner fetches their object (must succeed).
  4. Attack: every OTHER user requests that object with their own token.
     - Read:  2xx + victim's data returned            => VULNERABLE
     - Write: send a marker value, then confirm as the
              owner (verify_path) that it persisted   => VULNERABLE
  5. Control: unauthenticated request; 2xx => NO-AUTH.

Only run against systems you own or are authorised to test.
"""
import argparse, itertools, json, sys, uuid
import requests

MARKER = "BOLA-" + uuid.uuid4().hex[:8]
WRITE = {"PUT", "PATCH", "POST"}


def sub(obj, mapping):
    """Replace {KEY} placeholders inside nested JSON."""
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
        self.cfg, self.timeout = cfg, timeout
        self.base = cfg["base_url"].rstrip("/")
        self.allow_destructive = allow_destructive
        self.tokens, self.findings, self.results = {}, [], []

    def req(self, method, path, user=None, body=None):
        h = {"Authorization": f"Bearer {self.tokens[user]}"} if user else {}
        return requests.request(method, self.base + path, headers=h, json=body, timeout=self.timeout)

    def login(self):
        lg = self.cfg["login"]
        for name, creds in self.cfg["users"].items():
            r = requests.post(self.base + lg["path"], json=creds, timeout=self.timeout)
            r.raise_for_status()
            self.tokens[name] = r.json()[lg["token_field"]]

    def harvest_ids(self, user, ep):
        r = self.req("GET", ep["ids_from"], user)
        if not r.ok:
            return []
        data = r.json()
        rows = data if isinstance(data, list) else [data]
        return [str(x[ep["id_field"]]) for x in rows if ep["id_field"] in x]

    def record(self, ep, attacker, victim, oid, verdict, detail):
        row = dict(endpoint=ep["name"], method=ep["method"].upper(), path=ep["path"].replace("{id}", oid),
                   attacker=attacker, victim=victim, verdict=verdict, detail=detail)
        self.results.append(row)
        if verdict in ("VULNERABLE", "NO-AUTH"):
            self.findings.append(row)

    def test_endpoint(self, ep):
        method = ep["method"].upper()
        if method == "DELETE" and not self.allow_destructive:
            return
        owned = {u: self.harvest_ids(u, ep) for u in self.tokens}
        for victim, attacker in itertools.permutations(self.tokens, 2):
            for oid in owned[victim]:
                if oid in owned[attacker]:  # shared object: not a valid test
                    continue
                path = ep["path"].replace("{id}", oid)
                verify = ep.get("verify_path", ep["path"]).replace("{id}", oid)
                body = sub(ep.get("body"), {"MARKER": MARKER}) if ep.get("body") else None

                # baseline: owner must be able to read their own object
                base = self.req("GET", verify if method in WRITE else path, victim)
                if not base.ok:
                    self.record(ep, attacker, victim, oid, "SKIPPED", f"owner baseline HTTP {base.status_code}")
                    continue

                # control: no token at all
                anon = self.req(method, path, None, None if method in WRITE else body)
                if anon.ok:
                    self.record(ep, "(anonymous)", victim, oid, "NO-AUTH", f"HTTP {anon.status_code} without token")

                # the attack
                r = self.req(method, path, attacker, body)
                if not r.ok:
                    self.record(ep, attacker, victim, oid, "SAFE", f"HTTP {r.status_code}")
                    continue
                if method in WRITE:
                    ok = MARKER in self.req("GET", verify, victim).text
                    self.record(ep, attacker, victim, oid, "VULNERABLE" if ok else "SUSPECT",
                                "write persisted on victim's object" if ok
                                else f"HTTP {r.status_code} but change not observed")
                else:
                    ok = same_data(r, base)
                    self.record(ep, attacker, victim, oid, "VULNERABLE" if ok else "SUSPECT",
                                f"HTTP {r.status_code}, victim's data returned" if ok
                                else f"HTTP {r.status_code}, body differs from owner's view")

    def run(self):
        self.login()
        for ep in self.cfg["endpoints"]:
            self.test_endpoint(ep)
        return self.results


def main():
    ap = argparse.ArgumentParser(description="Automated BOLA tester")
    ap.add_argument("config")
    ap.add_argument("--json", help="write full results to this file")
    ap.add_argument("--allow-destructive", action="store_true", help="also test DELETE endpoints")
    a = ap.parse_args()
    s = Scanner(json.load(open(a.config)), a.allow_destructive)
    res = s.run()
    print(f"{'VERDICT':<11}{'ENDPOINT':<15}{'REQUEST':<34}{'ATTACKER→VICTIM':<18}DETAIL")
    for r in res:
        print(f"{r['verdict']:<11}{r['endpoint']:<15}{r['method'] + ' ' + r['path']:<34}"
              f"{r['attacker'] + '→' + r['victim']:<18}{r['detail']}")
    eps = {(f['method'], f['endpoint']) for f in s.findings}
    print(f"\n{len(s.findings)} finding(s) across {len(eps)} endpoint(s).")
    if a.json:
        json.dump(res, open(a.json, "w"), indent=2)
    sys.exit(1 if s.findings else 0)


if __name__ == "__main__":
    main()
