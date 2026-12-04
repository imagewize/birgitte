"""Follow nginx access logs, survive logrotate, feed a bounded ring buffer."""

import os
import time
from dataclasses import dataclass
from pathlib import Path

from birgitte.logparse import parse_line
from birgitte.ringbuffer import RingBuffer


@dataclass
class ReplayStats:
    lines: int
    parsed: int
    errors: int
    seconds: float
    rate: float
    kept: int
    dropped: int


def replay_file(path, ring: RingBuffer) -> ReplayStats:
    """Parse a whole log file once — the Phase 1 verification path."""
    t0 = time.perf_counter()
    lines = parsed = errors = 0
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            lines += 1
            rec = parse_line(line, source=str(path))
            if rec is None:
                errors += 1
                continue
            ring.append(rec)
            parsed += 1
    dt = time.perf_counter() - t0
    return ReplayStats(
        lines=lines,
        parsed=parsed,
        errors=errors,
        seconds=dt,
        rate=lines / dt if dt > 0 else 0.0,
        kept=len(ring),
        dropped=ring.dropped,
    )


class LogTailer:
    """Follows one or more log files; rotation is detected by inode change or truncation."""

    def __init__(
        self,
        paths,
        ring: RingBuffer,
        on_record=None,
        on_tick=None,
        poll_interval: float = 0.5,
        rotation_check_interval_s: float = 5.0,
        start_at_end: bool = True,
    ):
        self.paths = [Path(p) for p in paths]
        self.ring = ring
        self.on_record = on_record or (lambda rec: None)
        self.on_tick = on_tick
        self.poll_interval = poll_interval
        self.rotation_check_interval_s = rotation_check_interval_s
        # Follow like `tail -f`: files present at startup are read from EOF so a
        # restart never re-scores history. Files that appear later, and rotated
        # files, are read from the beginning.
        self.start_at_end = start_at_end
        self._initial_pass = True
        self._files: dict[Path, tuple] = {}  # path -> (fh, inode)
        self._last_rotation_check = 0.0
        self.emitted = 0
        self.parse_errors = 0

    def _open(self, path: Path, from_end: bool = False):
        fh = open(path, "r", encoding="utf-8", errors="replace")
        if from_end:
            fh.seek(0, os.SEEK_END)
        return fh, os.fstat(fh.fileno()).st_ino

    def _reopen(self, path: Path) -> None:
        old = self._files.pop(path, None)
        if old is not None:
            try:
                old[0].close()
            except OSError:
                pass
        self._files[path] = self._open(path)

    def _check_rotation(self) -> None:
        for path in self.paths:
            entry = self._files.get(path)
            if entry is None:
                continue
            try:
                st = os.stat(path)
            except FileNotFoundError:
                continue
            fh, ino = entry
            # truncated in place (copytruncate): file is now shorter than our offset
            if st.st_ino != ino or st.st_size < fh.tell():
                self._reopen(path)

    def _drain(self, path: Path) -> int:
        entry = self._files.get(path)
        if entry is None:
            try:
                self._files[path] = self._open(
                    path, from_end=self.start_at_end and self._initial_pass
                )
            except FileNotFoundError:
                return 0
            entry = self._files[path]
        n = 0
        fh = entry[0]
        while line := fh.readline():  # readline (not iteration) keeps tell() usable
            rec = parse_line(line, source=str(path))
            if rec is None:
                self.parse_errors += 1
                continue
            self.ring.append(rec)
            self.on_record(rec)
            self.emitted += 1
            n += 1
        return n

    def poll_once(self) -> int:
        """One non-blocking pass over all files; returns records emitted."""
        now = time.monotonic()
        if now - self._last_rotation_check >= self.rotation_check_interval_s:
            self._check_rotation()
            self._last_rotation_check = now
        n = sum(self._drain(p) for p in self.paths)
        self._initial_pass = False
        if self.on_tick is not None:
            self.on_tick()
        return n

    def run(self) -> None:
        while True:
            self.poll_once()
            time.sleep(self.poll_interval)
