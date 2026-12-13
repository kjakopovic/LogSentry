from collections import deque
from datetime import datetime, timedelta


class SlidingWindow[T]:
    """Stavke iz zadnjih `seconds` sekundi. Starije ispadaju pri svakom dodavanju."""

    def __init__(self, seconds: float) -> None:
        self.span = timedelta(seconds=seconds)
        self.items: deque[tuple[datetime, T]] = deque()

    def add(self, ts: datetime, item: T) -> None:
        self.items.append((ts, item))
        self.expire(ts)

    def expire(self, now: datetime) -> None:
        while self.items and now - self.items[0][0] > self.span:
            self.items.popleft()

    def values(self) -> list[T]:
        return [item for _, item in self.items]

    def __len__(self) -> int:
        return len(self.items)
