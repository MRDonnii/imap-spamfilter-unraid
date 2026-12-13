"""2.22.2: parse a YAML text once, hand out fresh copies.

The WebUI read and parsed accounts.yml up to eight times for one page (and
again for every 15-second status refresh): ~15 ms of pure-Python YAML each
time. safe_load() here keys a small cache on the TEXT itself (a SHA-256 of
it), so a changed file is always parsed again: there is no clock or mtime
that could go stale. Callers read the file as before and get a deep copy, so
one caller changing its dict never leaks into another's.
"""

from __future__ import annotations

import copy
import hashlib
import threading
from collections import OrderedDict
from typing import Any

import yaml

_MAX = 8  # accounts.yml plus a few earlier versions while it is being edited
_LOCK = threading.Lock()
_CACHE: OrderedDict[bytes, Any] = OrderedDict()


def safe_load(text: str | bytes) -> Any:
    """yaml.safe_load(text), parsed once per distinct text. Raises the same
    yaml.YAMLError as yaml.safe_load for invalid YAML (never cached)."""
    raw = text.encode("utf-8", "surrogatepass") if isinstance(text, str) else bytes(text)
    key = hashlib.sha256(raw).digest()
    with _LOCK:
        if key in _CACHE:
            _CACHE.move_to_end(key)
            return copy.deepcopy(_CACHE[key])
    data = yaml.safe_load(text)
    with _LOCK:
        _CACHE[key] = data
        _CACHE.move_to_end(key)
        while len(_CACHE) > _MAX:
            _CACHE.popitem(last=False)
    return copy.deepcopy(data)


def clear() -> None:
    with _LOCK:
        _CACHE.clear()
