#!/usr/bin/env python3
"""
openapi_import - turn an OpenAPI 3 spec (JSON, or YAML if PyYAML is installed)
into a bola_scan target config.

Picks every operation whose path has exactly one path parameter (/orders/{orderId},
/users/{userId}/profile, ...) and normalises that parameter to {id}.

For each one it needs a "list" endpoint to harvest the caller's own IDs. It tries the
collection path (everything before the parameter, e.g. /api/orders) if the spec
defines GET on it; otherwise supply --list-map /api/users=/api/me.

Write operations get a body with a {MARKER} value in the first string property.
DELETE is emitted too but only runs with bola_scan --allow-destructive.
"""
import argparse, json, re, sys

METHODS = ("get", "put", "patch", "delete")
PARAM = re.compile(r"\{([^}]+)\}")


def load(path):
    text = open(path).read()
    try:
        return json.loads(text)
    except ValueError:
        import yaml  # optional dependency
        return yaml.safe_load(text)


def body_for(op):
    schema = (((op.get("requestBody") or {}).get("content") or {})
              .get("application/json") or {}).get("schema") or {}
    for name, prop in (schema.get("properties") or {}).items():
        if prop.get("type") == "string":
            return {name: "{MARKER}"}
    return {}


def build(spec, base_url, id_field, list_map):
    paths = spec.get("paths", {})
    endpoints, skipped = [], []
    for path, item in paths.items():
        params = PARAM.findall(path)
        if len(params) != 1:
            if params:
                skipped.append(f"{path} ({len(params)} path params)")
            continue
        norm = path.replace("{" + params[0] + "}", "{id}")
        collection = path.split("{")[0].rstrip("/")
        list_ep = list_map.get(collection) or (collection if "get" in paths.get(collection, {}) else None)
        for m in METHODS:
            if m not in item:
                continue
            if not list_ep:
                skipped.append(f"{m.upper()} {path} (no list endpoint; use --list-map {collection}=<path>)")
                continue
            ep = {"name": norm, "method": m.upper(), "path": norm,
                  "ids_from": list_ep, "id_field": id_field}
            if m in ("put", "patch"):
                body = body_for(item[m])
                if not body:
                    skipped.append(f"{m.upper()} {path} (no string body property to use as marker)")
                    continue
                ep["body"] = body
                if "get" in item:
                    ep["verify_path"] = norm
            endpoints.append(ep)
    return {
        "base_url": base_url,
        "login": {"path": "/CHANGE_ME/login", "token_field": "token"},
        "users": {"userA": {"username": "CHANGE_ME", "password": "CHANGE_ME"},
                  "userB": {"username": "CHANGE_ME", "password": "CHANGE_ME"}},
        "endpoints": endpoints,
    }, skipped


def main():
    ap = argparse.ArgumentParser(description="OpenAPI -> bola_scan target config")
    ap.add_argument("spec")
    ap.add_argument("-o", "--output", default="-")
    ap.add_argument("--base-url", help="defaults to servers[0].url from the spec")
    ap.add_argument("--id-field", default="id")
    ap.add_argument("--list-map", action="append", default=[], metavar="COLLECTION=LIST_PATH")
    a = ap.parse_args()
    spec = load(a.spec)
    base = a.base_url or (spec.get("servers") or [{}])[0].get("url", "http://127.0.0.1")
    lm = dict(x.split("=", 1) for x in a.list_map)
    cfg, skipped = build(spec, base, a.id_field, lm)
    out = json.dumps(cfg, indent=2)
    (sys.stdout.write(out + "\n") if a.output == "-" else open(a.output, "w").write(out + "\n"))
    for s in skipped:
        print(f"skipped: {s}", file=sys.stderr)
    print(f"{len(cfg['endpoints'])} endpoint(s) generated. Fill in login + users before scanning.", file=sys.stderr)


if __name__ == "__main__":
    main()
