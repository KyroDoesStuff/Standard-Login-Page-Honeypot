# login-page honeypot

> A tiny local Flask app that looks like a generic **admin login page**.
> Every credential submitted is captured and **always rejected** — no real
> auth, no database, no valid password.

> [!WARNING]
> Run this only on machines and networks you own or are authorised to test.
> It binds to `127.0.0.1`, so it is **not reachable from other hosts**.

## At a glance

| | |
|---|---|
| **Stack** | Python 3.10+ · Flask *(only dependency)* |
| **Listens on** | `127.0.0.1:5000` |
| **Captures** | `/login` credentials · every `GET`, including 404s |
| **Stores** | `logs/attempts.jsonl` · `logs/visits.jsonl` |

## Quick start

```bash
py -3 -m venv .venv
.venv\Scripts\activate          # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
py -3 app.py                    # macOS/Linux: python3 app.py
```

Open **<http://127.0.0.1:5000>**. Skip the virtualenv if Flask is already installed.

While running, the terminal shows a **live table** of the last 12 attempts,
colour-coded and refreshed in place:

```text
LIVE LOGIN ATTEMPTS (3)
TIME      SOURCE IP        USERNAME          PASSWORD          PATH      USER-AGENT
--------------------------------------------------------------------------------------
23:52:41  127.0.0.1        admin             hunter2           /login    curl/8.5.0
23:52:49  127.0.0.1        root              toor              /login    sqlmap/1.7
```

Credentials are **escaped** (`\xNN`) before printing, so a malicious username
cannot inject terminal escape sequences. `Ctrl+C` stops the server.

## What gets logged

Both files are **JSON-lines**, appended thread-safely and never rewritten:

- **`logs/attempts.jsonl`** — one record per `POST /login`: credentials, client
  IP, user agent, full headers.
- **`logs/visits.jsonl`** — one record per `GET`, including 404s: page views and
  path scanning.

The `logs/` directory is created automatically and **git-ignored**.

## Viewing the logs

```bash
py -3 view_logs.py                # last 50 attempts
py -3 view_logs.py --limit 200    # last 200
py -3 view_logs.py --visits       # page views / recon
py -3 view_logs.py --json         # raw JSON lines
```

## Testing it

```bash
# a login attempt
curl -X POST http://127.0.0.1:5000/login -d "username=admin&password=hunter2"

# a "scanner-looking" attempt
curl -X POST http://127.0.0.1:5000/login \
  -H "X-Forwarded-For: 203.0.113.9" -H "User-Agent: sqlmap/1.7" \
  -d "username=root&password=toor"
```

## Layout

```text
app.py                 Flask app: routes + capture/logging
templates/login.html   login page (restyle freely)
static/style.css       minimal styling
view_logs.py           table viewer for logs/*.jsonl
requirements.txt       Flask only
logs/                  created at runtime
```

## Notes

- **Localhost only.** `HOST` and `PORT` are constants at the top of `app.py`.
  Binding to `0.0.0.0` exposes the page to your network — isolated lab only.
- **Log-size caps.** Bodies over `MAX_CONTENT_LENGTH` (**4 KB**) are rejected
  with `413` and never logged. Usernames and passwords are clipped to **128** and
  **256** characters, and the record gets `credentials_truncated: true` when a
  value was shortened — so one giant request cannot bloat the log files.
- **No debugger.** `app.debug` is `False` and `run_simple` is called with
  `use_debugger=False`; Flask's debug console would allow code execution.
- **No execution.** Nothing submitted is run; no shell, no database.
- **Sensitive data.** `logs/` holds real submitted passwords — treat it like a
  credential store.
