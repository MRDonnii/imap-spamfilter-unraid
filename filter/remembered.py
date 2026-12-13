"""2.23.0: the filter remembers senders a person called spam.

When somebody presses "Det er spam" (or moves a mail to Junk) for a sender,
new mail from the same sender (judged.sender_key: the registrable domain, or
the address for freemail) in the SAME mailbox is handled by its own score:

  * score at or over the threshold: caught as before, marked TH_USER_JUDGED
    (0 points) so the WebUI shows it as decided - nothing to press;
  * score up to EDGE_RANGE under the threshold: TH_USER_JUDGED adds
    BOOST points, so it is caught automatically. Between EDGE_RANGE and
    BOOST under the threshold it is "on the edge" (option 'kant'): caught,
    and shown once per sender in "Tjek disse";
  * further below (it looks like ordinary mail), or from a sender the
    mailbox corresponds with (known contact / reply): no points -
    TH_USER_JUDGED_LOW (0) delivers it and lists it in "Tjek disse".

A release / "ikke spam" of ANY mail from the sender, in any mailbox, makes the
filter forget the sender again (never fight a person's own release). Viruses
and other threats are left to the threat rules. Measured on 30 days of live
mail before it was built: 73 mails from 25 senders caught automatically, none
of them later released.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from typing import Any

import judged

DAYS = 180                   # a verdict older than this is forgotten
BOOST = 4.0                  # points under the threshold that still count as spam
EDGE_RANGE = 2.0             # caught without a look when at most this far under
CACHE_S = 60                 # the engine reuses one mailbox's list this long
SYMBOL = "TH_USER_JUDGED"
SYMBOL_LOW = "TH_USER_JUDGED_LOW"
SYMBOL_TRIAL = "TH_USER_JUDGED_TRIAL"  # Prøv: 0 points, nothing else changes
CONTACT_NAMES = frozenset({"TH_KNOWN_CONTACT", "TH_REPLY", "TH_REPLY_THREAD"})

_LOCK = threading.Lock()
_CACHE: dict[tuple[str, str], tuple[float, dict[str, int]]] = {}


def remembered(conn: sqlite3.Connection, account: str, now: int | None = None, *,
               days: int = DAYS) -> dict[str, int]:
    """{sender_key: number of spam verdicts by a person in `account` in the
    last `days`} without senders anybody released or kept (any mailbox, any
    time). Never raises (empty on a database error)."""
    now = int(now if now is not None else time.time())
    ham_actions = judged.HAM_ACTIONS
    q = ",".join("?" * len(ham_actions))
    spam: dict[str, int] = {}
    ham: set[str] = set()
    try:
        for acc, sender, verdict, by, action, at in conn.execute(
                f"SELECT account, sender, user_verdict, verdict_by, our_action, verdict_at FROM messages "
                f"WHERE user_verdict IN ('spam', 'ham') OR our_action IN ({q})", ham_actions):
            key = judged.sender_key(sender)
            if key is None:
                continue
            if verdict == "ham" or action in ham_actions:
                ham.add(key)
            elif (verdict == "spam" and by and str(acc) == account
                  and at is not None and int(at) >= now - days * 86400):
                spam[key] = spam.get(key, 0) + 1
    except (sqlite3.Error, TypeError, ValueError):
        return {}
    return {k: n for k, n in spam.items() if k not in ham}


def cached(conn: sqlite3.Connection, db_key: str, account: str) -> dict[str, int]:
    """remembered() for the engine, reused for CACHE_S per mailbox."""
    now = time.monotonic()
    with _LOCK:
        hit = _CACHE.get((db_key, account))
        if hit is not None and now - hit[0] < CACHE_S:
            return hit[1]
    value = remembered(conn, account)
    with _LOCK:
        _CACHE[(db_key, account)] = (now, value)
    return value


def forget_cache() -> None:
    with _LOCK:
        _CACHE.clear()


def symbol(known: dict[str, int], sender: Any, final: float, threshold: float, names: Any,
           threat: str | None) -> dict | None:
    """The TH_USER_JUDGED / TH_USER_JUDGED_LOW symbol for one scan, or None
    (sender not remembered, or a threat). Options: verdict count, then
    'fanget' (over the threshold), 'auto', 'kant', 'lav' or 'kontakt'."""
    if threat:
        return None
    key = judged.sender_key(sender)
    count = known.get(key or "", 0)
    if not key or count <= 0:
        return None
    n = str(count)
    if set(names or ()) & CONTACT_NAMES:
        return {"n": SYMBOL_LOW, "s": 0.0, "o": [n, "kontakt"]}
    if final >= threshold:
        return {"n": SYMBOL, "s": 0.0, "o": [n, "fanget"]}
    under = threshold - final
    if under <= EDGE_RANGE:
        return {"n": SYMBOL, "s": BOOST, "o": [n, "auto"]}
    if under <= BOOST:
        return {"n": SYMBOL, "s": BOOST, "o": [n, "kant"]}
    return {"n": SYMBOL_LOW, "s": 0.0, "o": [n, "lav"]}


def needs_look(symbols: list[dict] | None) -> str:
    """'kant' / 'lav' / 'kontakt' when a stored mail should be shown in
    "Tjek disse" because of this feature, '' otherwise."""
    for s in symbols or []:
        if s.get("n") in (SYMBOL, SYMBOL_LOW):
            opts = s.get("o") or []
            why = str(opts[1]) if len(opts) > 1 else ""
            return why if why in ("kant", "lav", "kontakt") else ""
    return ""


def decided(symbols: list[dict] | None) -> bool:
    """A caught mail the filter decided on a person's earlier verdict
    ('fanget' / 'auto'): nothing for anybody to press."""
    for s in symbols or []:
        if s.get("n") == SYMBOL:
            opts = s.get("o") or []
            return len(opts) > 1 and str(opts[1]) in ("fanget", "auto")
    return False
