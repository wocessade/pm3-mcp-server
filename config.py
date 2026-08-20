"""Environment-variable configuration for PM3 MCP Server."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

# Bundle label only — not the real client/firmware version.
DEFAULT_BUNDLE_TAG = "V9.0.6.7"

# Placeholders — set PM3_EXE_PATH / PM3_CWD in the environment for real use.
DEFAULT_EXE = r"C:\path\to\proxmark3.exe"
DEFAULT_CWD = r"C:\path\to\proxmark3"
DEFAULT_PORT = "COM3"
DEFAULT_TIMEOUT_SEC = 30
MAX_TIMEOUT_SEC = 120
RAW_TRUNCATE_BYTES = 32 * 1024
MAX_BATCH_COMMANDS = 8
MAX_WRITE_BLOCKS = 16


@dataclass(frozen=True)
class Config:
    exe_path: Path
    cwd: Path
    port: str
    timeout_sec: int
    keys_file: Optional[Path]
    bundle_tag: str
    lock_dir: Path

    @property
    def config_ok(self) -> bool:
        return self.exe_path.is_file() and self.cwd.is_dir()

    def validation_message(self) -> Optional[str]:
        if not self.exe_path.is_file():
            return f"PM3_EXE_PATH does not exist or is not a file: {self.exe_path}"
        if not self.cwd.is_dir():
            return f"PM3_CWD does not exist or is not a directory: {self.cwd}"
        return None


def _env(name: str, default: str) -> str:
    value = os.environ.get(name)
    if value is None or value.strip() == "":
        return default
    return value.strip()


def load_config() -> Config:
    exe = Path(_env("PM3_EXE_PATH", DEFAULT_EXE))
    cwd_raw = os.environ.get("PM3_CWD", "").strip()
    cwd = Path(cwd_raw) if cwd_raw else exe.parent

    port = _env("PM3_PORT", DEFAULT_PORT)
    try:
        timeout = int(_env("PM3_TIMEOUT_SEC", str(DEFAULT_TIMEOUT_SEC)))
    except ValueError:
        timeout = DEFAULT_TIMEOUT_SEC
    timeout = max(1, min(timeout, MAX_TIMEOUT_SEC))

    keys_raw = os.environ.get("PM3_KEYS_FILE", "").strip()
    if keys_raw:
        keys_file: Optional[Path] = Path(keys_raw)
    else:
        default_local = Path(__file__).resolve().parent / "keys.local.json"
        keys_file = default_local if default_local.is_file() else None

    lock_dir = Path(
        _env(
            "PM3_LOCK_DIR",
            str(Path(__file__).resolve().parent / ".proxmark3" / "locks"),
        )
    )

    return Config(
        exe_path=exe,
        cwd=cwd,
        port=port,
        timeout_sec=timeout,
        keys_file=keys_file,
        bundle_tag=_env("PM3_BUNDLE_TAG", DEFAULT_BUNDLE_TAG),
        lock_dir=lock_dir,
    )


# Module-level singleton loaded at import; tools may reload via load_config().
CONFIG = load_config()
