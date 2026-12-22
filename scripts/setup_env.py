"""Generate independent, local-only secrets without overwriting an existing .env."""

import os
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    path = ROOT / ".env"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        print(".env already exists; left unchanged.")
        return

    with os.fdopen(fd, "w", encoding="utf-8") as env_file:
        env_file.write(
            f"VULNDESK_DB_PASSWORD={secrets.token_hex(32)}\n"
            f"VULNDESK_TEST_DB_PASSWORD={secrets.token_hex(32)}\n"
            "APP_PORT=8000\n"
        )

    print("Generated local .env (do not commit or share it).")


if __name__ == "__main__":
    main()
