# Flask WAF Demo

A small educational Web Application Firewall built with Flask. It checks request paths, query values, and form fields for simple SQL injection and XSS patterns. Suspicious requests are blocked with a custom page and recorded in `blocked_requests.log`.

## Run it

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Then open http://127.0.0.1:5000.

Try a normal message first. For local testing, a search containing `' OR 1=1` or `<script>alert(1)</script>` should be blocked with HTTP 403.

## Note

This is a learning project, not a production WAF. Regex rules can have false positives and do not replace secure coding, parameterized queries, output encoding, rate limiting, or a real WAF.
