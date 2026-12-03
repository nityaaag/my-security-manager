# SQL Injection Lab (parameterized version)

A small local search endpoint that mirrors the search in My Security Manager and uses parameterized SQL to keep search input from being interpreted as SQL.

**Scope:** `127.0.0.1:8200` only. Do not point these payloads at any other system.

## Files
- `vulnerable_app.py`: the server (Python standard library only, no install needed).
- `sqli_poc.py`: sends normal and SQL-injection-shaped search strings to verify they are treated as data.
- `lab.db`: created automatically when the server starts.

## Run it

Terminal 1:
```powershell
cd c:\work\cursor-projects\pentest-learning\sqli-lab
python vulnerable_app.py
```

Terminal 2:
```powershell
cd c:\work\cursor-projects\pentest-learning\sqli-lab
python sqli_poc.py
```

## What the POC demonstrates

| # | Payload | Expected result |
|---|---|---|
| 1 | `Bank` | One row: alice's Bank entry |
| 2 | `'` | No SQL syntax error |
| 3 | `x' OR 1=1 --` | Treated as search text; Bob's entries are not returned |
| 4 | `zzz' UNION SELECT 1, name, sql FROM sqlite_master --` | Treated as search text; schema is not returned |
| 5 | `zzz' UNION SELECT id, username, password_hash FROM users --` | Treated as search text; user data is not returned |

## Why the fix works

The search value is passed separately from the SQL statement:
```python
sql = "SELECT ... WHERE user_id = ? AND site_name LIKE ?"
rows = con.execute(sql, (1, f"%{q}%")).fetchall()
```

SQLite treats each bound value as data, not SQL syntax, so quotes and SQL operators in the search string cannot alter the query. `%` and `_` remain `LIKE` wildcards.

## Try it yourself

Open this in a browser:
```
http://127.0.0.1:8200/search?q=x'%20OR%201=1%20--
```

The response contains no rows for this search string; it does not return Bob's entries.
