from pathlib import Path

LOG_FILE = Path(__file__).resolve().parent / "blocked_requests.log"


def log_blocked_request(timestamp, ip, method, path, reason, matched_pattern, payload):
    """Append one readable blocked-request event to the local log file."""
    log_line = (
        f"[{timestamp}] IP={ip} | METHOD={method} | PATH={path} | "
        f"REASON={reason} | PATTERN={matched_pattern} | PAYLOAD={payload}\n"
    )
    with LOG_FILE.open("a", encoding="utf-8") as log_file:
        log_file.write(log_line)
