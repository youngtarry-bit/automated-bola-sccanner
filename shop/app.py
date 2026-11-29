"""
VulnShop - a deliberately vulnerable shopping REST API (like crAPI/VAmPI).
FOR LOCAL TESTING ONLY. Never deploy. Bind to 127.0.0.1.

Planted flaws (OWASP API1:2023 BOLA):
  GET  /api/orders/<id>            no ownership check
  PUT  /api/orders/<id>            no ownership check (write BOLA)
  GET  /api/orders/<id>/invoice    no ownership check
  GET  /api/users/<id>/profile     no ownership check
Safe control (scanner must NOT flag it):
  GET  /api/addresses/<id>         enforces ownership
"""
import secrets
from flask import Flask, jsonify, request

app = Flask(__name__)

USERS = {
    1: {"id": 1, "username": "alice", "password": "alice-pw", "email": "alice@shop.test", "card_last4": "4242"},
    2: {"id": 2, "username": "bob", "password": "bob-pw", "email": "bob@shop.test", "card_last4": "1881"},
}
ORDERS = {
    1001: {"id": 1001, "user_id": 1, "items": ["Headphones"], "total": 59.99, "shipping_address": "1 Alice Way"},
    1002: {"id": 1002, "user_id": 1, "items": ["USB-C Cable"], "total": 9.50, "shipping_address": "1 Alice Way"},
    1003: {"id": 1003, "user_id": 2, "items": ["Desk Lamp"], "total": 34.00, "shipping_address": "2 Bob Street"},
}
ADDRESSES = {
    501: {"id": 501, "user_id": 1, "line": "1 Alice Way"},
    502: {"id": 502, "user_id": 2, "line": "2 Bob Street"},
}
PRODUCTS = [{"id": 1, "name": "Headphones", "price": 59.99}, {"id": 2, "name": "Desk Lamp", "price": 34.0}]
TOKENS = {}  # token -> user_id


def current_user():
    h = request.headers.get("Authorization", "")
    if h.startswith("Bearer "):
        return TOKENS.get(h[7:])
    return None


def need_auth():
    uid = current_user()
    return uid, (None if uid else (jsonify(error="unauthenticated"), 401))


@app.post("/api/login")
def login():
    d = request.get_json(silent=True) or {}
    for u in USERS.values():
        if u["username"] == d.get("username") and u["password"] == d.get("password"):
            t = secrets.token_hex(16)
            TOKENS[t] = u["id"]
            return jsonify(token=t)
    return jsonify(error="bad credentials"), 401


@app.get("/api/products")
def products():
    return jsonify(PRODUCTS)


@app.get("/api/me")
def me():
    uid, err = need_auth()
    if err: return err
    return jsonify({k: v for k, v in USERS[uid].items() if k != "password"})


@app.get("/api/orders")
def list_orders():
    uid, err = need_auth()
    if err: return err
    return jsonify([o for o in ORDERS.values() if o["user_id"] == uid])


@app.get("/api/orders/<int:oid>")
def get_order(oid):  # VULNERABLE: authenticated, but never checks ownership
    uid, err = need_auth()
    if err: return err
    o = ORDERS.get(oid)
    return (jsonify(o), 200) if o else (jsonify(error="not found"), 404)


@app.put("/api/orders/<int:oid>")
def update_order(oid):  # VULNERABLE: any user can change anyone's shipping address
    uid, err = need_auth()
    if err: return err
    o = ORDERS.get(oid)
    if not o: return jsonify(error="not found"), 404
    addr = (request.get_json(silent=True) or {}).get("shipping_address")
    if addr: o["shipping_address"] = addr
    return jsonify(o)


@app.get("/api/orders/<int:oid>/invoice")
def invoice(oid):  # VULNERABLE
    uid, err = need_auth()
    if err: return err
    o = ORDERS.get(oid)
    if not o: return jsonify(error="not found"), 404
    return jsonify(order_id=oid, billed_to=USERS[o["user_id"]]["email"], total=o["total"])


@app.get("/api/users/<int:user_id>/profile")
def profile(user_id):  # VULNERABLE: leaks email + card digits
    uid, err = need_auth()
    if err: return err
    u = USERS.get(user_id)
    if not u: return jsonify(error="not found"), 404
    return jsonify({k: v for k, v in u.items() if k != "password"})


@app.get("/api/addresses")
def list_addresses():
    uid, err = need_auth()
    if err: return err
    return jsonify([a for a in ADDRESSES.values() if a["user_id"] == uid])


@app.get("/api/addresses/<int:aid>")
def get_address(aid):  # SECURE: ownership enforced
    uid, err = need_auth()
    if err: return err
    a = ADDRESSES.get(aid)
    if not a or a["user_id"] != uid:
        return jsonify(error="not found"), 404
    return jsonify(a)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
