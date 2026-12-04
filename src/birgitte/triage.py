"""Local triage: heuristic scoring, per-IP windows, suspicious batching, PR evaluation."""

import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone

from birgitte.features import MILD_PATH_NAMES, request_features

DEFAULT_THRESHOLDS = {
    "path_entropy": 4.5,
    "ua_entropy": 4.0,
    "requests_per_ip_per_window": 120,
    "repeat_path_per_ip": 3,
    "error_mix": 0.7,
    "error_mix_min_requests": 5,
    "suspicion_threshold": 1.0,
}

WEIGHTS = {
    "path_entropy": 0.4,
    "ua_entropy": 0.1,
    "scanner_ua": 1.0,
    "tool_ua": 0.1,
    "critical_path": 1.0,
    "mild_path": 0.25,
    "mild_path_cap": 0.6,
    "unknown_method": 0.6,
    "ip_rate": 0.5,
    "error_mix": 0.4,
    "repeat_path": 0.8,
    "tod_anomaly": 0.2,
}


@dataclass
class Batch:
    opened_at: float
    records: list

    @property
    def max_score(self) -> float:
        return max((r.get("triage_score", 0.0) for r in self.records), default=0.0)

    def to_json(self) -> dict:
        return {
            "type": "batch",
            "opened_at": self.opened_at,
            "count": len(self.records),
            "max_score": round(self.max_score, 3),
            "records": self.records,
        }


class TriageEngine:
    """Scores records with tuned heuristics and batches suspicious ones for escalation."""

    def __init__(
        self,
        thresholds: dict | None = None,
        window_seconds: float = 60,
        batch_max_lines: int = 50,
        now=None,
        ignore_mild_paths=None,
    ):
        unknown = sorted(set(ignore_mild_paths or []) - set(MILD_PATH_NAMES))
        if unknown:
            raise ValueError(f"unknown mild path name(s) {unknown}; valid: {list(MILD_PATH_NAMES)}")
        # Mild signals another layer already handles (e.g. fail2ban's wp-login jail,
        # nginx 444 on xmlrpc) contribute no score here.
        self.ignore_mild_paths = frozenset(ignore_mild_paths or [])
        self.th = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
        self.window_seconds = window_seconds
        self.batch_max_lines = batch_max_lines
        self._now = now or time.time
        self._ip_windows: dict[str, deque] = defaultdict(deque)  # ip -> [(ts, status)]
        self._ip_path: dict[tuple, deque] = defaultdict(deque)  # (ip, method, path) -> [ts]
        self._last_sweep = 0.0
        self._batch: list = []
        self._batch_opened: float | None = None
        # time-of-day baseline state
        self._tod_idx = -1
        self._tod_cur: dict[int, int] = defaultdict(int)
        self._tod_totals: dict[int, int] = defaultdict(int)
        self._tod_windows: dict[int, int] = defaultdict(int)
        self.stats = {"scored": 0, "suspicious": 0, "batches": 0}

    def _tick_tod(self, now: float) -> int:
        idx = int(now // self.window_seconds)
        if idx != self._tod_idx:
            if self._tod_idx >= 0:
                for hour, count in self._tod_cur.items():
                    self._tod_totals[hour] += count
                    self._tod_windows[hour] += 1
            self._tod_cur = defaultdict(int)
            self._tod_idx = idx
        hour = datetime.fromtimestamp(now, tz=timezone.utc).hour
        self._tod_cur[hour] += 1
        return hour

    def _prune(self, dq: deque, now: float, get_ts) -> deque:
        cutoff = now - self.window_seconds
        while dq and get_ts(dq[0]) < cutoff:
            dq.popleft()
        return dq

    def _sweep(self, now: float) -> None:
        """Drop per-IP/path keys whose window has fully expired, so state stays
        bounded by live traffic instead of every IP and path ever seen."""
        if now - self._last_sweep < self.window_seconds:
            return
        self._last_sweep = now
        cutoff = now - self.window_seconds
        for d, last in ((self._ip_windows, lambda e: e[-1][0]), (self._ip_path, lambda e: e[-1])):
            for k in [k for k, dq in d.items() if not dq or last(dq) < cutoff]:
                del d[k]

    def score(self, rec: dict, now: float | None = None) -> tuple[float, list[str]]:
        now = self._now() if now is None else now
        self._sweep(now)
        f = request_features(rec)
        if self.ignore_mild_paths:
            mild = f["mild_paths"]
            if self.ignore_mild_paths.intersection(mild):
                # /wp-login.php also matches the generic php-probe; an ignored named
                # path must not leak its score back through that catch-all.
                mild = [n for n in mild if n != "php-probe"]
            f["mild_paths"] = [n for n in mild if n not in self.ignore_mild_paths]
        score = 0.0
        reasons: list[str] = []

        if f["path_entropy"] >= self.th["path_entropy"]:
            score += WEIGHTS["path_entropy"]
            reasons.append(f"path_entropy={f['path_entropy']:.2f}")
        if f["ua_entropy"] >= self.th["ua_entropy"]:
            score += WEIGHTS["ua_entropy"]
            reasons.append(f"ua_entropy={f['ua_entropy']:.2f}")
        if f["scanner_ua"]:
            score += WEIGHTS["scanner_ua"]
            reasons.append("scanner_ua")
        elif f["tool_ua"]:
            score += WEIGHTS["tool_ua"]
            reasons.append("tool_ua")
        if f["critical_paths"]:
            score += WEIGHTS["critical_path"]
            reasons.append("critical_path:" + ",".join(f["critical_paths"]))
        if f["mild_paths"]:
            w = min(WEIGHTS["mild_path"] * len(f["mild_paths"]), WEIGHTS["mild_path_cap"])
            score += w
            reasons.append("path:" + ",".join(f["mild_paths"]))
        if f["unknown_method"]:
            score += WEIGHTS["unknown_method"]
            reasons.append(f"unknown_method={rec.get('method')!r}")

        ip = rec.get("ip", "")
        status = int(rec.get("status") or 0)
        win = self._prune(self._ip_windows[ip], now, get_ts=lambda e: e[0])
        win.append((now, status))
        if len(win) >= self.th["requests_per_ip_per_window"]:
            score += WEIGHTS["ip_rate"]
            reasons.append(f"ip_rate={len(win)}")
        errs = sum(1 for _, s in win if s >= 400)
        if (
            len(win) >= self.th["error_mix_min_requests"]
            and errs / len(win) >= self.th["error_mix"]
        ):
            score += WEIGHTS["error_mix"]
            reasons.append(f"error_mix={errs}/{len(win)}")

        key = (ip, rec.get("method", ""), rec.get("path", ""))
        pwin = self._prune(self._ip_path[key], now, get_ts=lambda t: t)
        pwin.append(now)
        if len(pwin) >= self.th["repeat_path_per_ip"]:
            score += WEIGHTS["repeat_path"]
            reasons.append(f"repeat_path={len(pwin)}")

        hour = self._tick_tod(now)
        if self._tod_windows[hour] >= 3:
            expected = self._tod_totals[hour] / self._tod_windows[hour]
            if self._tod_cur[hour] > max(3 * expected, 50):
                score += WEIGHTS["tod_anomaly"]
                reasons.append(f"tod_anomaly hour={hour}")

        self.stats["scored"] += 1
        return score, reasons

    def process(self, rec: dict, now: float | None = None) -> Batch | None:
        """Score a record; suspicious ones join the open batch. Returns a Batch when one closes."""
        now = self._now() if now is None else now
        score, reasons = self.score(rec, now)
        if score >= self.th["suspicion_threshold"]:
            self.stats["suspicious"] += 1
            if self._batch_opened is None:
                self._batch_opened = now
            self._batch.append({**rec, "triage_score": round(score, 3), "triage_reasons": reasons})
            if len(self._batch) >= self.batch_max_lines:
                return self.flush()
        if (
            self._batch
            and self._batch_opened is not None
            and now - self._batch_opened >= self.window_seconds
        ):
            return self.flush()
        return None

    def maybe_flush(self, now: float | None = None) -> Batch | None:
        """Close the open batch once the window has elapsed — call on every tick,
        so quiet periods still emit batches without waiting for new traffic."""
        now = self._now() if now is None else now
        if (
            self._batch
            and self._batch_opened is not None
            and now - self._batch_opened >= self.window_seconds
        ):
            return self.flush()
        return None

    def flush(self) -> Batch | None:
        if not self._batch:
            return None
        batch = Batch(opened_at=self._batch_opened or self._now(), records=self._batch)
        self._batch = []
        self._batch_opened = None
        self.stats["batches"] += 1
        return batch


def evaluate_rows(engine: TriageEngine, rows: list[dict]) -> dict:
    """Score labelled rows ({"label": ..., "record": {...}}) in ts order; return PR metrics."""
    tp = fp = fn = tn = 0
    false_pos: list = []
    false_neg: list = []
    for row in rows:
        rec = row["record"]
        ts = datetime.fromisoformat(rec["ts"].replace("Z", "+00:00")).timestamp()
        score, _ = engine.score(rec, now=ts)
        pred = score >= engine.th["suspicion_threshold"]
        attack = row["label"] == "attack"
        if pred and attack:
            tp += 1
        elif pred:
            fp += 1
            false_pos.append((rec.get("path"), round(score, 2)))
        elif attack:
            fn += 1
            false_neg.append((rec.get("path"), round(score, 2)))
        else:
            tn += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positives": false_pos,
        "false_negatives": false_neg,
    }
