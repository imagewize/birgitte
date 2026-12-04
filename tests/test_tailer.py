"""Tailer tests: ring buffer behavior, replay, rotation via inode change."""

import os
from pathlib import Path

from birgitte.ringbuffer import RingBuffer
from birgitte.tailer import LogTailer, replay_file

FIXTURE = Path(__file__).parent / "fixtures" / "access.sample.log"

LINE_A = '203.0.113.10 - - [04/Dec/2026:10:15:30 +0000] "GET /a HTTP/1.1" 200 10 "-" "t"\n'
LINE_B = '203.0.113.11 - - [04/Dec/2026:10:16:00 +0000] "GET /b HTTP/1.1" 404 20 "-" "t"\n'


def test_ring_buffer_drop_oldest():
    rb = RingBuffer(maxlen=3)
    for i in range(5):
        rb.append(i)
    assert len(rb) == 3
    assert rb.dropped == 2
    assert list(rb) == [2, 3, 4]
    assert rb.latest(2) == [3, 4]


def test_replay_fixture():
    rb = RingBuffer(maxlen=10000)
    stats = replay_file(FIXTURE, rb)
    assert stats.lines == 6
    assert stats.parsed == 5
    assert stats.errors == 1
    assert stats.rate > 0
    assert len(rb) == 5 and rb.dropped == 0


def test_replay_ring_drops_oldest():
    rb = RingBuffer(maxlen=2)
    stats = replay_file(FIXTURE, rb)
    assert stats.kept == 2
    assert stats.dropped == 3  # 5 parsed - 2 kept
    assert rb.latest(1)[0]["path"] == "/api/v1/users"  # last parsed line wins


def test_tailer_follow_and_rotation(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(LINE_A, encoding="utf-8")
    records = []
    rb = RingBuffer(maxlen=100)
    t = LogTailer([log], rb, on_record=records.append, rotation_check_interval_s=0)

    assert t.poll_once() == 1
    assert records[0]["path"] == "/a"
    assert t.poll_once() == 0  # nothing new

    # logrotate-style: rename old file, create a fresh one
    os.rename(log, tmp_path / "access.log.1")
    log.write_text(LINE_B, encoding="utf-8")
    assert t.poll_once() == 1
    assert records[-1]["path"] == "/b"
    assert records[-1]["ip"] == "203.0.113.11"
    assert t.emitted == 2 and t.parse_errors == 0


def test_tailer_on_tick(tmp_path):
    log = tmp_path / "a.log"
    log.write_text(LINE_A, encoding="utf-8")
    ticks = []
    t = LogTailer(
        [log], RingBuffer(maxlen=10), on_tick=lambda: ticks.append(1), rotation_check_interval_s=0
    )
    t.poll_once()
    t.poll_once()
    assert len(ticks) == 2


def test_tailer_missing_file_then_appears(tmp_path):
    log = tmp_path / "later.log"
    t = LogTailer([log], RingBuffer(maxlen=10), rotation_check_interval_s=0)
    assert t.poll_once() == 0  # does not exist yet, no crash
    log.write_text(LINE_A, encoding="utf-8")
    assert t.poll_once() == 1
