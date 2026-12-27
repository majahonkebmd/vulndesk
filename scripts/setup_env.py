"""Create or extend local .env without changing existing nonempty secrets."""
import os
import re
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECRET_KEYS = (
    "VULNDESK_DB_PASSWORD", "VULNDESK_TEST_DB_PASSWORD",
    "VULNDESK_WEB_DB_PASSWORD", "VULNDESK_TEST_WEB_DB_PASSWORD",
    "VULNDESK_SESSION_SECRET", "VULNDESK_TEST_SESSION_SECRET",
)


def extend_env(path):
    path = Path(path)
    if not path.exists():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write("".join(f"{key}={secrets.token_hex(32)}\n" for key in SECRET_KEYS))
            out.write("APP_PORT=8000\n")
        return True
    original = path.read_text(encoding="utf-8")
    missing = []
    for key in SECRET_KEYS:
        matches = re.findall(rf"^\s*(?:export\s+)?{key}\s*=([^\n]*)$", original, re.M)
        if len(matches) > 1 or (matches and matches[0].strip() in ("", "''", '""')):
            raise ValueError(f"Resolve duplicate or blank {key} in .env before continuing.")
        if not matches:
            missing.append(key)
    if not missing:
        return False
    # Append only; preserve database passwords, ports, and all existing values.
    with path.open("a", encoding="utf-8") as out:
        if original and not original.endswith("\n"):
            out.write("\n")
        out.write("".join(f"{key}={secrets.token_hex(32)}\n" for key in missing))
    return True


def main():
    try:
        changed = extend_env(ROOT / ".env")
    except (ValueError, OSError) as exc:
        print(f"Configuration not changed: {exc}")
        return 1
    print("Local .env prepared; existing values preserved." if changed else ".env already complete; left unchanged.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
