"""File lock to prevent multiple MCP instances from racing the same COM port."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Optional

from errors import PM3DeviceError


class DeviceLock:
    """Best-effort exclusive lock keyed by COM / device port name."""

    def __init__(self, lock_dir: Path, port: str, timeout_sec: float = 10.0) -> None:
        self.lock_dir = Path(lock_dir)
        self.port = port
        safe = "".join(c if c.isalnum() else "_" for c in port)
        self.lock_path = self.lock_dir / f"pm3_{safe}.lock"
        self.timeout_sec = timeout_sec
        self._fh: Optional[object] = None

    def acquire(self) -> None:
        self.lock_dir.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + self.timeout_sec
        while True:
            try:
                fd = os.open(
                    str(self.lock_path),
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                )
                os.write(fd, f"{os.getpid()}\n".encode("ascii"))
                self._fh = fd
                return
            except FileExistsError:
                if self._stale_lock():
                    try:
                        self.lock_path.unlink(missing_ok=True)  # type: ignore[call-arg]
                    except TypeError:
                        # Python <3.8 compat not needed; keep for safety
                        if self.lock_path.exists():
                            self.lock_path.unlink()
                    continue
                if time.monotonic() >= deadline:
                    raise PM3DeviceError(
                        f"Could not acquire device lock for {self.port}; "
                        "another MCP instance or stale lock may hold the port. "
                        "Do not run alongside the official GUI on the same COM.",
                        details={"port": self.port, "lock_path": str(self.lock_path)},
                    )
                time.sleep(0.1)

    def _stale_lock(self) -> bool:
        try:
            text = self.lock_path.read_text(encoding="ascii").strip()
            pid = int(text.splitlines()[0])
        except (OSError, ValueError, IndexError):
            return True
        # On Windows, os.kill(pid, 0) is not reliable; treat missing process via OpenProcess.
        try:
            os.kill(pid, 0)
            return False
        except OSError:
            return True
        except AttributeError:
            return False

    def release(self) -> None:
        if self._fh is not None:
            try:
                os.close(self._fh)  # type: ignore[arg-type]
            except OSError:
                pass
            self._fh = None
        try:
            if self.lock_path.exists():
                self.lock_path.unlink()
        except OSError:
            pass

    def __enter__(self) -> "DeviceLock":
        self.acquire()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.release()
