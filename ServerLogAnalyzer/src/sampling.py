"""
sampling.py - stream sampling (random / Bernoulli and reservoir).

Big Data concept: you cannot keep or re-read an unbounded stream, so you keep a
*small, statistically valid sample* and estimate the whole from it.

Random (Bernoulli) sampling vs reservoir sampling
-------------------------------------------------
                       Bernoulli (random)              Reservoir (Algorithm R)
 Rule                  keep each event with prob. p    keep exactly k events
 Sample size           grows with the stream (~p * N)  fixed = k, whatever N is
 Memory                none (decision per event)       k events
 Needs to know N?      no                              no
 Chance event is kept  p for every event               k / N for every event seen so far
 Best for              a fixed *rate* of output        a fixed *memory* budget over a
                       (e.g. "store 5 % of routine     stream of unknown length
                       traffic")

Both are UNBIASED, so an estimate such as "error rate in the sample" is a valid
estimate of the error rate of the whole stream. ``estimate_proportion`` returns it
together with a 95 % margin of error.

Sampling here is a NON-DESTRUCTIVE TAP: it marks/records events but never removes
them from the pipeline, because the security rules that run afterwards must see
every event (see docs/ARCHITECTURE.md, decision D4).
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple


@dataclass
class SamplingConfig:
    bernoulli_p: float = 0.05        # share of events marked as "sampled"
    reservoir_size: int = 500        # fixed-size uniform sample of the whole stream
    seed: Optional[int] = None


class BernoulliSampler:
    """Independent coin flip per event: P(keep) = p."""

    def __init__(self, p: float, seed: Optional[int] = None) -> None:
        if not 0.0 < p <= 1.0:
            raise ValueError("p must be in (0, 1]")
        self.p = p
        self._rng = random.Random(seed)
        self.seen = 0
        self.sampled = 0

    def offer(self) -> bool:
        self.seen += 1
        if self._rng.random() < self.p:
            self.sampled += 1
            return True
        return False

    def estimate_total(self) -> float:
        """Horvitz-Thompson estimate of the number of events seen: n_sampled / p."""
        return self.sampled / self.p

    def estimate_count(self, matches_in_sample: int) -> float:
        """Scale a count measured inside the sample up to the whole stream."""
        return matches_in_sample / self.p


class ReservoirSampler:
    """Algorithm R (Vitter, 1985): a uniform random sample of fixed size k from a stream of unknown length.

    Invariant: after N items, every item seen so far is in the reservoir with probability k / N.
      * While fewer than k items were seen, keep everything.
      * Item number n (n > k): draw j uniformly from 0..n-1; if j < k, it replaces reservoir[j].
        It enters with probability k/n, and each old item survives with probability
        1 - (k/n)(1/k) = (n-1)/n, so inclusion probabilities stay k/n for everyone.
    """

    def __init__(self, k: int, seed: Optional[int] = None) -> None:
        if k < 1:
            raise ValueError("k must be >= 1")
        self.k = k
        self._rng = random.Random(seed)
        self._items: List[Any] = []
        self.seen = 0

    def offer(self, item: Any) -> bool:
        """Returns True if the item is now inside the reservoir."""
        self.seen += 1
        if len(self._items) < self.k:
            self._items.append(item)
            return True
        j = self._rng.randrange(self.seen)
        if j < self.k:
            self._items[j] = item
            return True
        return False

    def sample(self) -> List[Any]:
        return list(self._items)

    def __len__(self) -> int:
        return len(self._items)

    def estimate_proportion(self, predicate: Callable[[Any], bool]) -> Tuple[float, float]:
        """Return ``(p_hat, margin_95)``: share of the stream satisfying ``predicate`` (normal approximation)."""
        n = len(self._items)
        if n == 0:
            return 0.0, 1.0
        p_hat = sum(1 for x in self._items if predicate(x)) / n
        finite_correction = math.sqrt(max(0.0, 1 - n / self.seen)) if self.seen else 1.0
        margin = 1.96 * math.sqrt(p_hat * (1 - p_hat) / n) * finite_correction
        return p_hat, margin


class SamplingStage:
    """Pipeline component: runs both samplers on every clean event (non-destructively)."""

    def __init__(self, config: SamplingConfig | None = None) -> None:
        self.config = config or SamplingConfig()
        self.bernoulli = BernoulliSampler(self.config.bernoulli_p, self.config.seed)
        seed2 = None if self.config.seed is None else self.config.seed + 1
        self.reservoir = ReservoirSampler(self.config.reservoir_size, seed2)

    def process(self, event: Dict[str, Any]) -> None:
        event["sampled"] = self.bernoulli.offer()
        self.reservoir.offer(event)

    def stats(self, exact_total: int = 0, exact_errors: int = 0) -> Dict[str, Any]:
        """Sampling statistics, plus a comparison of sample-based estimates with the exact numbers."""
        is_error = lambda e: e["status"] >= 400  # noqa: E731
        sample_in_bernoulli = self.bernoulli.sampled
        res_p, res_margin = self.reservoir.estimate_proportion(is_error)
        return {
            "bernoulli_p": self.config.bernoulli_p,
            "bernoulli_seen": self.bernoulli.seen,
            "bernoulli_sampled": sample_in_bernoulli,
            "bernoulli_estimated_total": round(self.bernoulli.estimate_total()) if sample_in_bernoulli else 0,
            "reservoir_k": self.config.reservoir_size,
            "reservoir_size": len(self.reservoir),
            "reservoir_seen": self.reservoir.seen,
            "reservoir_error_rate": res_p,
            "reservoir_error_margin": res_margin,
            "exact_total": exact_total,
            "exact_error_rate": (exact_errors / exact_total) if exact_total else 0.0,
        }
