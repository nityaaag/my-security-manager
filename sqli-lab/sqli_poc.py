"""Regression check: SQL-injection-shaped input stays data in the lab endpoint.

Run the lab first (vulnerable_app.py), then: python sqli_poc.py
"""

import json
import http.client
import urllib.parse

HOST, PORT = "127.0.0.1", 8200


def get(payload: str):
    path = "/search?q=" + urllib.parse.quote(payload, safe="")
    conn = http.client.HTTPConnection(HOST, PORT, timeout=5)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read())
    finally:
        conn.close()


def show(title: str, payload: str, note: str) -> None:
    status, body = get(payload)
    print(f"\n--- {title} ---")
    print(f"payload sent : {payload!r}")
    print(f"note         : {note}")
    print(f"HTTP status  : {status}")
    if "rows" in body:
        print(f"SQL statement: {body['query']}")
        for row in body["rows"]:
            print(f"  row        : {row}")
    else:
        print(f"SQL statement: {body.get('query')}")
        print(f"error        : {body.get('error')}")


def main() -> None:
    show(
        "1. Normal search (baseline)",
        "Bank",
        "Should return only alice's 'Bank' entry. This is what a normal user sees.",
    )
    show(
        "2. Single quote is treated as search text",
        "'",
        "The request should succeed without a SQL syntax error.",
    )
    show(
        "3. Boolean-injection-shaped search",
        "x' OR 1=1 --",
        "The string is treated as search text; it must not return bob's entries.",
    )
    show(
        "4. UNION-shaped schema search",
        "zzz' UNION SELECT 1, name, sql FROM sqlite_master --",
        "The string is treated as search text; it must not return schema data.",
    )
    show(
        "5. UNION-shaped user-data search",
        "zzz' UNION SELECT id, username, password_hash FROM users --",
        "The string is treated as search text; it must not return user data.",
    )


if __name__ == "__main__":
    main()
