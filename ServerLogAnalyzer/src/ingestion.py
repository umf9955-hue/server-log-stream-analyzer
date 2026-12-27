"""
ingestion.py - the stream-ingestion component (producer/consumer buffer).

Big Data concepts demonstrated here
-----------------------------------
* PRODUCER-CONSUMER  - the generator thread (producer) puts events in, the
                       processor thread (consumer) takes micro-batches out.
* BACK-PRESSURE      - the queue is *bounded*. Its fill ratio is the clearest
                       signal that the consumer cannot keep up, and the load
                       shedder uses it (see filtering.py).
* NO SILENT LOSS     - if the queue is completely full, the event is counted as
                       an overflow. Overflows are reported on the dashboard and
                       raise a ``data_loss`` alert.

Every event is stored as ``(arrival_time, event)``. The arrival time lets the
engine measure end-to-end latency (queueing delay + processing time).
"""
from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

Item = Tuple[float, Any]  # (time.perf_counter() at arrival, raw event)


@dataclass
class IngestionConfig:
    max_queue_size: int = 20_000
    # 0  -> never block: a full queue drops (and counts) the event, like a network source
    #       that cannot be slowed down.
    # >0 -> the producer waits up to this many seconds (classic back-pressure).
    put_timeout_s: float = 0.0


class IngestionBuffer:
    """Thread-safe bounded buffer between the producer and the consumer."""

    def __init__(self, config: IngestionConfig | None = None) -> None:
        self.config = config or IngestionConfig()
        if self.config.max_queue_size < 1:
            raise ValueError("max_queue_size must be >= 1")
        self._q: "queue.Queue[Item]" = queue.Queue(maxsize=self.config.max_queue_size)
        self._lock = threading.Lock()
        self.received = 0       # events offered by producers
        self.accepted = 0       # events that entered the queue
        self.overflow = 0       # events lost because the queue was full
        self.peak_depth = 0

    # ----- producer side -------------------------------------------------- #
    def put_batch(self, events: List[Any]) -> int:
        """Offer a batch. Returns how many events were accepted."""
        arrival = time.perf_counter()
        timeout = self.config.put_timeout_s
        accepted = 0
        for event in events:
            try:
                if timeout > 0:
                    self._q.put((arrival, event), timeout=timeout)
                else:
                    self._q.put_nowait((arrival, event))
                accepted += 1
            except queue.Full:
                pass  # counted below, never ignored
        with self._lock:
            self.received += len(events)
            self.accepted += accepted
            self.overflow += len(events) - accepted
            depth = self._q.qsize()
            if depth > self.peak_depth:
                self.peak_depth = depth
        return accepted

    # ----- consumer side -------------------------------------------------- #
    def get_batch(self, max_items: int = 500, timeout: float = 0.1) -> List[Item]:
        """Wait up to ``timeout`` for the first event, then take whatever else is ready."""
        items: List[Item] = []
        try:
            items.append(self._q.get(timeout=timeout))
        except queue.Empty:
            return items
        while len(items) < max_items:
            try:
                items.append(self._q.get_nowait())
            except queue.Empty:
                break
        return items

    # ----- monitoring ----------------------------------------------------- #
    @property
    def depth(self) -> int:
        return self._q.qsize()

    @property
    def fill_ratio(self) -> float:
        return self._q.qsize() / self.config.max_queue_size

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "received": self.received,
                "accepted": self.accepted,
                "overflow": self.overflow,
                "depth": self._q.qsize(),
                "capacity": self.config.max_queue_size,
                "fill_ratio": round(self._q.qsize() / self.config.max_queue_size, 4),
                "peak_depth": self.peak_depth,
            }
