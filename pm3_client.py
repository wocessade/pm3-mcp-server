"""PM3Client: subprocess wrapper around proxmark3.exe with whitelist & batching."""

from __future__ import annotations

import re
import subprocess
import time
from dataclasses import dataclass
from typing import Optional, Sequence

from config import (
    CONFIG,
    MAX_BATCH_COMMANDS,
    MAX_TIMEOUT_SEC,
    RAW_TRUNCATE_BYTES,
    Config,
    load_config,
)
from device_lock import DeviceLock
from errors import ConfigError, PM3DeviceError, ValidationError

# Allowed command prefixes (space-normalized lowercase match on first tokens).
ALLOWED_PREFIXES: tuple[str, ...] = (
    "hf 14a info",
    "hf 14a reader",
    "hf mf info",
    "hf mf rdbl",
    "hf mf rdsc",
    "hf mf wrbl",
    "hf mf csetuid",
    "hf mf csetblk",
    "hf mf cgetblk",
    "hf mf cgetsc",
    "hf mf gen3uid",
    "hf mf gen3blk",
    "hf mf gdmsetblk",
    "hf mf gdmcfg",
    "hf mf fchk",
    "hf mf dump",
    "hf mf nested",
    "hf search",
    "hw version",
    "hw status",
)

# Explicitly forbidden — never auto-run irreversible / brick paths.
FORBIDDEN_SUBSTRINGS: tuple[str, ...] = (
    "gen3freeze",
    "gdmsetcfg",
    "flash",
    "bootrom",
    "hf mf hardnested",
    "autopwn",
)

_INJECTION_RE = re.compile(r"[;|&`$\n\r]")
_HEX_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]+)$")


@dataclass
class RunResult:
    stdout: str
    stderr: str
    returncode: int
    commands: list[str]
    duration_ms: int
    client_version: Optional[str] = None

    @property
    def combined(self) -> str:
        parts = [self.stdout or "", self.stderr or ""]
        return "\n".join(p for p in parts if p)

    @property
    def raw_truncated(self) -> str:
        text = self.combined
        if len(text.encode("utf-8", errors="replace")) <= RAW_TRUNCATE_BYTES:
            return text
        # Truncate by characters approximating byte budget.
        return text[:RAW_TRUNCATE_BYTES] + "\n…[truncated]"


def normalize_hex(value: str, *, expected_len: Optional[int] = None, name: str = "hex") -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{name} must be a hex string")
    m = _HEX_RE.match(value.strip())
    if not m:
        raise ValidationError(f"{name} is not valid hex: {value!r}")
    cleaned = m.group(1).lower()
    if expected_len is not None and len(cleaned) != expected_len:
        raise ValidationError(
            f"{name} must be exactly {expected_len} hex chars, got {len(cleaned)}"
        )
    return cleaned


def validate_block(block: int) -> int:
    if not isinstance(block, int) or isinstance(block, bool):
        raise ValidationError(f"block must be int 0–255, got {block!r}")
    if block < 0 or block > 255:
        raise ValidationError(f"block must be int 0–255, got {block}")
    return block


def validate_data_hex(data_hex: str) -> str:
    return normalize_hex(data_hex, expected_len=32, name="data_hex")


def validate_key_hex(key_hex: str) -> str:
    return normalize_hex(key_hex, expected_len=12, name="key_hex")


def validate_command(command: str) -> str:
    if not isinstance(command, str) or not command.strip():
        raise ValidationError("command must be a non-empty string")
    # Reject injection on the raw string before whitespace normalization
    # (normalization would otherwise collapse newlines into spaces).
    if _INJECTION_RE.search(command):
        raise ValidationError(
            "command contains forbidden injection characters (; | & $ ` newline)"
        )
    cmd = " ".join(command.strip().split())
    lower = cmd.lower()
    for bad in FORBIDDEN_SUBSTRINGS:
        if bad in lower:
            raise ValidationError(f"command contains forbidden operation: {bad}")
    if not any(lower.startswith(prefix) for prefix in ALLOWED_PREFIXES):
        raise ValidationError(
            f"command not in whitelist: {cmd!r}. "
            "Allowed prefixes: hf mf … / hf 14a … / hw version|status"
        )
    return cmd


class PM3Client:
    def __init__(self, config: Optional[Config] = None) -> None:
        self.config = config or load_config()

    def ensure_config(self) -> None:
        msg = self.config.validation_message()
        if msg:
            raise ConfigError(msg)

    def run(
        self,
        commands: Sequence[str],
        *,
        timeout_sec: Optional[int] = None,
        use_lock: bool = True,
    ) -> RunResult:
        """Run one or more whitelisted PM3 commands via `-c` batching."""
        self.ensure_config()
        if not commands:
            raise ValidationError("commands list must not be empty")

        validated = [validate_command(c) for c in commands]
        chunks = [
            validated[i : i + MAX_BATCH_COMMANDS]
            for i in range(0, len(validated), MAX_BATCH_COMMANDS)
        ]

        base_timeout = timeout_sec or self.config.timeout_sec
        # Linear allowance with hard cap.
        per_chunk_timeout = min(
            MAX_TIMEOUT_SEC,
            max(base_timeout, base_timeout + 5 * (max(len(c) for c in chunks) - 1)),
        )

        stdout_parts: list[str] = []
        stderr_parts: list[str] = []
        returncode = 0
        t0 = time.monotonic()
        client_version: Optional[str] = None

        def _run_chunks() -> None:
            nonlocal returncode, client_version
            for chunk in chunks:
                batch = "; ".join(chunk)
                args = [
                    str(self.config.exe_path),
                    self.config.port,
                    "-c",
                    batch,
                ]
                try:
                    proc = subprocess.run(
                        args,
                        cwd=str(self.config.cwd),
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        shell=False,
                        timeout=per_chunk_timeout,
                    )
                except subprocess.TimeoutExpired as exc:
                    raise PM3DeviceError(
                        f"PM3 command timed out after {per_chunk_timeout}s",
                        details={"commands": list(chunk), "port": self.config.port},
                    ) from exc
                except OSError as exc:
                    raise PM3DeviceError(
                        f"Failed to start proxmark3.exe: {exc}",
                        details={"exe": str(self.config.exe_path)},
                    ) from exc

                out = proc.stdout or ""
                err = proc.stderr or ""
                stdout_parts.append(out)
                stderr_parts.append(err)
                returncode = proc.returncode
                if client_version is None:
                    client_version = _extract_client_version(out + "\n" + err)

                if proc.returncode != 0:
                    combined = (out + "\n" + err).lower()
                    if "port" in combined or "cannot open" in combined or "serial" in combined:
                        raise PM3DeviceError(
                            "PM3 device/port error (is COM free and not used by GUI?)",
                            details={
                                "port": self.config.port,
                                "returncode": proc.returncode,
                                "stderr": err[:2000],
                            },
                        )
                if not out.strip() and err.strip() and (
                    "port" in err.lower() or "cannot open" in err.lower()
                ):
                    raise PM3DeviceError(
                        "PM3 produced empty stdout with port error on stderr",
                        details={"port": self.config.port, "stderr": err[:2000]},
                    )

        if use_lock:
            with DeviceLock(self.config.lock_dir, self.config.port):
                _run_chunks()
        else:
            _run_chunks()

        duration_ms = int((time.monotonic() - t0) * 1000)
        return RunResult(
            stdout="\n".join(stdout_parts),
            stderr="\n".join(stderr_parts),
            returncode=returncode,
            commands=validated,
            duration_ms=duration_ms,
            client_version=client_version,
        )

    def run_version(self) -> RunResult:
        """Lightweight version probe via `--version` (no COM required)."""
        self.ensure_config()
        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                [str(self.config.exe_path), "--version"],
                cwd=str(self.config.cwd),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
                timeout=15,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise PM3DeviceError(f"Failed to run proxmark3 --version: {exc}") from exc
        text = (proc.stdout or "") + "\n" + (proc.stderr or "")
        return RunResult(
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
            returncode=proc.returncode,
            commands=["--version"],
            duration_ms=int((time.monotonic() - t0) * 1000),
            client_version=_extract_client_version(text),
        )


_CLIENT_VER_RE = re.compile(
    r"Client:\s*(Iceman[^\n]*)",
    re.IGNORECASE,
)
_CLIENT_VER_SHORT_RE = re.compile(r"\bv4\.\d+\b", re.IGNORECASE)


def _extract_client_version(text: str) -> Optional[str]:
    m = _CLIENT_VER_RE.search(text)
    if m:
        return m.group(1).strip()
    m2 = _CLIENT_VER_SHORT_RE.search(text)
    if m2:
        return m2.group(0)
    return None


# Default client instance bound to module CONFIG.
default_client = PM3Client(CONFIG)
