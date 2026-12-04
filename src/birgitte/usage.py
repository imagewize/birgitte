"""Runtime API usage tracking: tokens, estimated cost, monthly soft cap.

Estimates only: the provider's invoice stays authoritative and the key's own
limit in the provider console remains the hard cap. Totals live in a small JSON
file in the state dir (written atomically) so they survive restarts.
"""

import json
import logging
import os
import tempfile
import time
from pathlib import Path

log = logging.getLogger("birgitte")

DEFAULT_USAGE_FILE = "/var/lib/birgitte/usage.json"
CAP_ACTIONS = ("warn", "fail-open")
KEEP_DAYS = 62


def _empty() -> dict:
    return {
        "calls": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "unknown_usage_calls": 0,
        "est_cost_usd": 0.0,
    }


def parse_usage(resp: dict) -> dict | None:
    """Extract {"prompt_tokens", "completion_tokens"} from a chat response, or None."""
    usage = resp.get("usage") if isinstance(resp, dict) else None
    if not isinstance(usage, dict):
        return None
    prompt, completion = usage.get("prompt_tokens"), usage.get("completion_tokens")
    total = usage.get("total_tokens")
    if isinstance(prompt, bool) or not isinstance(prompt, int):
        return None
    if isinstance(completion, bool) or not isinstance(completion, int):
        if isinstance(total, int) and not isinstance(total, bool) and total >= prompt:
            completion = total - prompt
        else:
            return None
    return {"prompt_tokens": max(prompt, 0), "completion_tokens": max(completion, 0)}


def estimate_cost(usage: dict | None, price_per_million: float) -> float:
    if not usage:
        return 0.0
    return (usage["prompt_tokens"] + usage["completion_tokens"]) * price_per_million / 1_000_000


class UsageTracker:
    def __init__(
        self,
        path=DEFAULT_USAGE_FILE,
        price_per_million: float = 0.0,
        cap_usd_monthly: float | None = None,
        cap_action: str = "warn",
        clock=time.time,
    ):
        self.path = Path(path) if path else None
        self.price = float(price_per_million or 0.0)
        self.cap = float(cap_usd_monthly) if cap_usd_monthly else None
        self.cap_action = cap_action
        self.clock = clock
        self.data = load_usage(self.path)
        self._warned_write = False

    @classmethod
    def from_config(cls, gateway_cfg: dict, clock=time.time) -> "UsageTracker":
        return cls(
            path=gateway_cfg.get("usage_file", DEFAULT_USAGE_FILE),
            price_per_million=gateway_cfg.get("api_price_per_million_tokens", 0.0),
            cap_usd_monthly=gateway_cfg.get("spend_cap_usd_monthly"),
            cap_action=gateway_cfg.get("spend_cap_action", "warn"),
            clock=clock,
        )

    def _keys(self) -> tuple[str, str]:
        t = time.gmtime(self.clock())
        return time.strftime("%Y-%m-%d", t), time.strftime("%Y-%m", t)

    def record(self, usage: dict | None, billable: bool) -> dict:
        """Count one model call. Returns the usage dict for the verdict event.

        A missing `usage` still counts the call (tokens unknown, cost 0).
        Only billable (api) calls carry an estimated cost.
        """
        cost = estimate_cost(usage, self.price) if billable else 0.0
        day, month = self._keys()
        for bucket in (
            self.data["days"].setdefault(day, _empty()),
            self.data["months"].setdefault(month, _empty()),
        ):
            bucket["calls"] += 1
            if usage:
                bucket["prompt_tokens"] += usage["prompt_tokens"]
                bucket["completion_tokens"] += usage["completion_tokens"]
            else:
                bucket["unknown_usage_calls"] += 1
            bucket["est_cost_usd"] = round(bucket["est_cost_usd"] + cost, 8)
        self._prune()
        self._save()
        return {
            "prompt_tokens": usage["prompt_tokens"] if usage else None,
            "completion_tokens": usage["completion_tokens"] if usage else None,
            "est_cost_usd": round(cost, 8),
        }

    def month_cost(self) -> float:
        return self.data["months"].get(self._keys()[1], _empty())["est_cost_usd"]

    def over_cap(self) -> bool:
        return self.cap is not None and self.month_cost() >= self.cap

    def blocks_api(self) -> bool:
        return self.over_cap() and self.cap_action == "fail-open"

    def take_cap_warning(self) -> dict | None:
        """Once per month, when the cap is first passed: an event to log, else None."""
        if not self.over_cap():
            return None
        month = self._keys()[1]
        if month in self.data["cap_warned"]:
            return None
        self.data["cap_warned"].append(month)
        self._save()
        return {
            "type": "alert",
            "level": "warning",
            "error": (
                f"estimated spend ${self.month_cost():.4f} passed gateway.spend_cap_usd_monthly "
                f"${self.cap} for {month}"
                + ("; api calls stopped (fail-open)" if self.cap_action == "fail-open" else "")
            ),
        }

    def summary(self) -> dict:
        day, month = self._keys()
        return {
            "type": "usage",
            "today": {"date": day, **self.data["days"].get(day, _empty())},
            "month": {"month": month, **self.data["months"].get(month, _empty())},
            "spend_cap_usd_monthly": self.cap,
            "spend_cap_action": self.cap_action,
        }

    def _prune(self) -> None:
        days = self.data["days"]
        for old in sorted(days)[:-KEEP_DAYS]:
            del days[old]

    def _save(self) -> None:
        if self.path is None:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".usage-")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(self.data, fh, separators=(",", ":"))
                os.chmod(tmp, 0o640)
                os.replace(tmp, self.path)
            except BaseException:
                os.unlink(tmp)
                raise
        except OSError as exc:
            if not self._warned_write:  # keep counting in memory, warn once
                self._warned_write = True
                log.warning("usage: cannot write %s: %s (totals not persisted)", self.path, exc)


def load_usage(path) -> dict:
    data = {"version": 1, "days": {}, "months": {}, "cap_warned": []}
    if not path:
        return data
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return data
    if isinstance(raw, dict):
        for key in ("days", "months"):
            if isinstance(raw.get(key), dict):
                data[key] = {
                    k: {**_empty(), **v} for k, v in raw[key].items() if isinstance(v, dict)
                }
        if isinstance(raw.get("cap_warned"), list):
            data["cap_warned"] = [m for m in raw["cap_warned"] if isinstance(m, str)]
    return data
