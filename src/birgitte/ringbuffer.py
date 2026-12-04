"""Bounded ring buffer with drop-oldest semantics and a drop counter."""

from collections import deque


class RingBuffer:
    def __init__(self, maxlen: int = 10000):
        if maxlen <= 0:
            raise ValueError("maxlen must be > 0")
        self._buf: deque = deque(maxlen=maxlen)
        self.dropped = 0

    @property
    def maxlen(self) -> int:
        return self._buf.maxlen

    def append(self, item) -> None:
        if len(self._buf) == self.maxlen:
            self.dropped += 1
        self._buf.append(item)

    def latest(self, n: int) -> list:
        return list(self._buf)[-n:]

    def __len__(self) -> int:
        return len(self._buf)

    def __iter__(self):
        return iter(self._buf)
