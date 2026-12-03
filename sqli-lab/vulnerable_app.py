"""SQL injection learning app with a parameterized search. Listens on 127.0.0.1.

Mirrors the search in My Security Manager (GET /api/entries?q=) and demonstrates
how to keep user input separate from SQL syntax.
"""

import json
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

DB_PATH = Path(__file__).resolve().parent / "lab.db"
HOST, PORT = "127.0.0.1", 8200


def init_db() -> None:
    if DB_PATH.exists():
        DB_PATH.unlink()
    con = sqlite3.connect(DB_PATH)
    con.executescript(
        """
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT);
        CREATE TABLE entries (id INTEGER PRIMARY KEY, user_id INTEGER,
                              site_name TEXT, username TEXT, password_ciphertext BLOB);
        INSERT INTO users VALUES
            (1, 'alice', '$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaC1hbGljZQ'),
            (2, 'bob',   '$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaC1ib2I');
        INSERT INTO entries VALUES
            (1, 1, 'Bank',   'alice',             x'00'),
            (2, 1, 'GitHub', 'alice@example.com', x'00'),
            (3, 2, 'Email',  'bob@example.com',   x'00');
        """
    )
    con.commit()
    con.close()


def search_entries(q: str):
    sql = (
        "SELECT id, site_name, username FROM entries "
        "WHERE user_id = ? AND site_name LIKE ?"
    )
    con = sqlite3.connect(DB_PATH)
    try:
        rows = con.execute(sql, (1, f"%{q}%")).fetchall()
        return 200, {"query": sql, "rows": rows}
    except sqlite3.Error as exc:
        # Keep database errors visible for local lab testing.
        return 500, {"error": str(exc), "query": sql}
    finally:
        con.close()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlparse(self.path)
        if url.path != "/search":
            self._send(404, {"detail": "not found"})
            return
        q = parse_qs(url.query).get("q", [""])[0]
        status, body = search_entries(q)
        self._send(status, body)

    def _send(self, status, body):
        data = json.dumps(body, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        print("[lab]", fmt % args)


if __name__ == "__main__":
    init_db()
    print(f"SQLi lab running at http://{HOST}:{PORT}/search?q=...  (Ctrl+C to stop)")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
