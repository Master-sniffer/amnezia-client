import base64
import os
from pathlib import Path

encoded = os.environ.get("BACKUP_FILE_BASE64", "").strip()
if encoded:
    backup = Path(os.environ["RUNNER_TEMP"]) / "test.backup"
    backup.write_bytes(base64.b64decode("".join(encoded.split()), validate=True))
elif os.environ.get("IS_FORK", "").lower() == "true":
    print("::notice::Testing both app lists with the public Windows backup in this fork")
    backup = Path("client/tests/data/windows-app-routing.backup").resolve(strict=True)
else:
    raise SystemExit("BACKUP_FILE_BASE64 secret is not set")
if not backup.stat().st_size:
    raise SystemExit("The backup fixture is empty")
with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as output:
    print(f"BACKUP_PATH={backup}", file=output)
