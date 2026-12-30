"""A request-local assessment date; never changes process-wide datetime behavior."""

from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, time, timezone

_as_of = ContextVar("cpct_assessment_date", default=None)


@contextmanager
def assessment_date(value):
    token = _as_of.set(value)
    try:
        yield
    finally:
        _as_of.reset(token)


def assessment_now(tz):
    value = _as_of.get()
    if value is None:
        return datetime.now(tz)
    return datetime.combine(value, time.min, tzinfo=timezone.utc).astimezone(tz)
