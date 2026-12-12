"""Time normalization and fixed-interval scheduling helpers."""

import datetime
from typing import Iterator, Tuple, Union

UTC = datetime.timezone.utc
EPOCH = datetime.datetime(1970, 1, 1, tzinfo=UTC)

TimeLike = Union[datetime.datetime, int, float, str]


def ensure_utc(value: datetime.datetime) -> datetime.datetime:
    """Return a timezone-aware UTC datetime."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def parse_timestamp(value: TimeLike) -> datetime.datetime:
    """Parse epoch values and common ISO-8601 timestamps into UTC."""
    if isinstance(value, datetime.datetime):
        return ensure_utc(value)
    if isinstance(value, bool):
        raise TypeError("boolean is not a timestamp")
    if isinstance(value, (int, float)):
        number = float(value)
        absolute = abs(number)
        if absolute >= 1_000_000_000_000_000:
            number /= 1_000_000
        elif absolute >= 1_000_000_000_000:
            number /= 1_000
        return datetime.datetime.fromtimestamp(number, tz=UTC)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("empty timestamp")
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.datetime.fromisoformat(text)
        except ValueError:
            formats = (
                "%Y-%m-%d %H:%M:%S%z",
                "%Y-%m-%d %H:%M:%S.%f%z",
                "%Y/%m/%d %H:%M:%S",
                "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%d",
            )
            for date_format in formats:
                try:
                    parsed = datetime.datetime.strptime(text, date_format)
                    break
                except ValueError:
                    continue
            else:
                raise ValueError(f"unsupported timestamp: {value!r}") from None
        return ensure_utc(parsed)
    raise TypeError(f"unsupported timestamp type: {type(value).__name__}")


def isoformat(value: TimeLike) -> str:
    """Return a compact UTC ISO-8601 representation."""
    return parse_timestamp(value).isoformat().replace("+00:00", "Z")


def epoch_microseconds(value: TimeLike) -> int:
    """Return an integer microsecond epoch, suitable for SQL ordering."""
    return int(parse_timestamp(value).timestamp() * 1_000_000)


def from_epoch_microseconds(value: int) -> datetime.datetime:
    """Convert stored microseconds back to a UTC datetime."""
    return EPOCH + datetime.timedelta(microseconds=int(value))


def floor_to_interval(
    value: TimeLike, interval: datetime.timedelta
) -> datetime.datetime:
    """Floor a timestamp to a fixed interval anchored at the Unix epoch."""
    timestamp = parse_timestamp(value)
    elapsed = timestamp - EPOCH
    return EPOCH + (elapsed // interval) * interval


def iter_windows(
    start: TimeLike, end: TimeLike, interval: datetime.timedelta
) -> Iterator[Tuple[datetime.datetime, datetime.datetime]]:
    """Yield half-open aligned windows covering ``[start, end)``."""
    if interval <= datetime.timedelta(0):
        raise ValueError("interval must be positive")
    current = floor_to_interval(start, interval)
    end_time = parse_timestamp(end)
    while current < end_time:
        window_end = current + interval
        yield current, window_end
        current = window_end
