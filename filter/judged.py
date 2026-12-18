"""Senders the people have already judged (2.19.1) - TH-Beast spamfilter.

'Tjek disse' (ui_mail.review_items) and its phone notification
(push.on_review) offer caught mail that MAY be legitimate. A mail that is
there only because its score is close to the threshold is left out when the
same sender has already been called spam by a person ("Det er spam",
"Lær som spam", a move to Junk) and nobody has ever released or rescued mail
from it: the person has answered that question. Mail with a real reason
(known contact, reply, protected address, own domain, 'Altid igennem' that
could not be verified) is always offered.

The sender is its registrable domain (zoo-friends.help); for freemail
(gmail.com, hotmail.dk ...) only the exact address, since anyone can have
one. Verdicts from every mailbox count: a campaign that one person called
spam is the same campaign in the next mailbox. Nothing is moved or learned
here; hidden mail stays in the Spamfilter folder and in the spam list.
"""

from __future__ import annotations

import functools
import re
import sqlite3
from email.utils import parseaddr
from typing import Any, Iterable, Mapping

JUDGED_DAYS = 180
HAM_ACTIONS = ("manual_release", "user_rescued")


@functools.lru_cache(maxsize=8192)
def _address(sender: str) -> str:
    """The lower-case address of a From value (parseaddr is slow; 2.22.2)."""
    return (parseaddr(sender)[1] or "").strip().lower()


def sender_key(sender: Any) -> str | None:
    """'dom:zoo-friends.help' / 'addr:x@gmail.com' / None."""
    addr = _address(str(sender or ""))
    if "@" not in addr:
        return None
    dom = addr.rpartition("@")[2].strip(".")
    if not dom or "." not in dom:
        return None
    try:
        import contacts  # noqa: PLC0415

        if contacts.is_freemail(dom):
            return f"addr:{addr}"
    except Exception:  # noqa: BLE001 - without the freemail list: address only (strict)
        return f"addr:{addr}"
    try:
        import lookalike  # noqa: PLC0415

        reg = lookalike.registrable(dom) or dom
    except Exception:  # noqa: BLE001
        reg = dom
    return f"dom:{reg}"


def judged_spam(conn: sqlite3.Connection, now: int, *, days: int = JUDGED_DAYS) -> set[str]:
    """Sender keys a person called spam in the last `days` and never released
    or rescued (in any mailbox, also earlier than `days`). Never raises."""
    spam: set[str] = set()
    ham: set[str] = set()
    q = ",".join("?" * len(HAM_ACTIONS))
    try:
        for sender, verdict, action, ts in conn.execute(
                f"SELECT sender, user_verdict, our_action, COALESCE(scanned_at, received_at, first_seen) "
                f"FROM messages WHERE user_verdict IN ('spam', 'ham') OR our_action IN ({q})", HAM_ACTIONS):
            key = sender_key(sender)
            if key is None:
                continue
            if verdict == "ham" or action in HAM_ACTIONS:
                ham.add(key)
            elif verdict == "spam" and ts is not None and int(ts) >= now - days * 86400:
                spam.add(key)
    except (sqlite3.Error, TypeError, ValueError):
        return set()
    return spam - ham


def already_judged(sender: Any, judged: Iterable[str]) -> bool:
    key = sender_key(sender)
    return key is not None and key in judged


# ---------------------------------------------------------------------------
# 2.19.2: obvious spam left out of 'Tjek disse'. Measured on 3 weeks of live
# mail (69 borderline mails): these rules hid 49 of 59 spam and none of the
# 10 mails people released - all 10 came from senders seen before.

AI_SURE = 0.8
FIRST_CONTACT_SIGNS = frozenset({
    "TH_PAY_PHISH", "TH_SUBJECT_MIXED_SCRIPT", "TH_NEW_DOMAIN", "TH_FROM_ABUSED_TLD", "TH_LURE_SUBJECT",
    "TH_LURE_SUBJECT_STRONG", "FUZZY_DENIED", "FUZZY_LOCAL_SPAM", "TH_FROM_NAME_HOMOGLYPH", "TH_BRAND_SPOOF",
    "TH_SUBJECT_BRAND"})
DMARC_PASS = frozenset({"DMARC_POLICY_ALLOW", "TH_PROVIDER_AUTH_PASS"})


def ai_sure_spam(conn: sqlite3.Connection, now: int, *, days: int = 31) -> set[tuple[str, str]]:
    """(account, message_id) the local AI called spam or phishing with
    confidence >= AI_SURE. Never raises."""
    try:
        return {(str(a), str(m)) for a, m in conn.execute(
            "SELECT account, message_id FROM ai_verdicts WHERE verdict IN ('spam', 'phishing') "
            "AND confidence >= ? AND created_at >= ?", (AI_SURE, now - days * 86400))}
    except (sqlite3.Error, TypeError, ValueError):
        return set()


# 2.19.3: a link on a URL blocklist, rspamd's link-text phishing check, or
# Bayes nearly sure (BAYES_SPAM >= 4 of 5.1, learnt from the people's own
# verdicts) - also with a DMARC pass, since a spammer's own domain passes.
URL_SIGNS = frozenset({
    "PHISHING", "RSPAMD_URIBL", "URIBL_BLACK", "URIBL_RED", "DBL_SPAM", "DBL_PHISH", "DBL_ABUSE",
    "DBL_ABUSE_PHISH", "DBL_ABUSE_REDIR", "DBL_ABUSE_MALWARE", "SURBL_MULTI", "ABUSE_SURBL", "PH_SURBL_MULTI",
    "CRACKED_SURBL", "SEM_URIBL", "SEM_URIBL_FRESH15", "MSBL_EBL"})
BAYES_SURE = 4.0


def ai_sure_ham(conn: sqlite3.Connection, now: int, *, days: int = 31) -> set[tuple[str, str]]:
    """(account, message_id) the local AI called legitimate with confidence
    >= AI_SURE (2.20). Never raises."""
    try:
        return {(str(a), str(m)) for a, m in conn.execute(
            "SELECT account, message_id FROM ai_verdicts WHERE verdict='ham' "
            "AND confidence >= ? AND created_at >= ?", (AI_SURE, now - days * 86400))}
    except (sqlite3.Error, TypeError, ValueError):
        return set()


def obvious_spam(names: Iterable[str], ai_sure: bool, *, unknown: bool = False, bayes: float = 0.0) -> str:
    """Why a borderline-only mail is obvious spam ('' = offer it): the AI is
    sure, or it is from an unknown sender (TH_FIRST_CONTACT, or `unknown`
    from unknown_sender()) without a DMARC pass, with a spam sign, a
    blocklisted link or a Bayes score of BAYES_SURE or more."""
    names = set(names or ())
    if ai_sure:
        return "ai"
    if ("TH_FIRST_CONTACT" in names or unknown) and (
            not names & DMARC_PASS or names & FIRST_CONTACT_SIGNS or names & URL_SIGNS or bayes >= BAYES_SURE):
        return "first_contact"
    return ""


def bayes_of(symbols: Iterable[Any]) -> float:
    """BAYES_SPAM's score from parsed symbols ([{'n':..,'s':..}]), else 0."""
    for sym in symbols or ():
        try:
            if sym.get("n") == "BAYES_SPAM":
                return float(sym.get("s") or 0.0)
        except (AttributeError, TypeError, ValueError):
            continue
    return 0.0


# ---------------------------------------------------------------------------
# 2.19.3: TH_FIRST_CONTACT is only on the first scan - a rescan finds the
# mail's own history row and drops it, so two thirds of caught mail had no
# first-contact mark. unknown_sender() asks the database instead. Measured on
# 90 days of live mail: with it 142 spam left 'Tjek disse' and none of the 18
# mails people released.

CAUGHT_ACTIONS = ("moved_to_junk", "pending_move", "flagged", "flag", "move_failed", "provider_junk")
# Caught mail to a protected address that is offered for no other reason is
# left out when its score is this far over the threshold (score 33 with
# Spamhaus, fuzzy and SPF fail - nobody needs to look at that).
PROTECTED_HIDE_MARGIN = 10.0


def unknown_sender(conn: sqlite3.Connection, account: str, sender: Any, message_id: str, ts: Any) -> bool:
    """No earlier mail from this sender (registrable domain, or the freemail
    address) reached this mailbox: every earlier one was caught or called
    spam. False when unsure. Never raises."""
    key = sender_key(sender)
    if key is None or ts is None:
        return False
    kind, val = key.split(":", 1)
    pats = (f"%{val}%",) if kind == "addr" else (f"%@{val}%", f"%.{val}%")
    q = ",".join("?" * len(CAUGHT_ACTIONS))
    like = " OR ".join("lower(sender) LIKE ?" for _ in pats)
    try:
        row = conn.execute(
            f"SELECT 1 FROM messages WHERE account=? AND message_id<>? "
            f"AND COALESCE(scanned_at, received_at, first_seen) < ? AND COALESCE(our_action, '') NOT IN ({q}) "
            f"AND COALESCE(user_verdict, '') <> 'spam' AND ({like}) LIMIT 1",
            (str(account), str(message_id), int(ts), *CAUGHT_ACTIONS, *pats)).fetchone()
    except (sqlite3.Error, TypeError, ValueError):
        return False
    return row is None


def protected_hidden(names: Iterable[str], score: Any, threshold: float) -> bool:
    """A mail offered only because it went to a protected address, scored
    PROTECTED_HIDE_MARGIN or more over the threshold."""
    try:
        return "TH_PROTECTED_RCPT" in set(names or ()) and float(score) >= float(threshold) + PROTECTED_HIDE_MARGIN
    except (TypeError, ValueError):
        return False


# ---------------------------------------------------------------------------
# 2.24.0: one answer to "is this caught mail already decided?" for Tjek disse
# and its phone notification. Before, every reason but the score kept a mail
# on the list, so senders called spam 40 times, blocked senders and mail the
# AI was sure about were asked again and again ("you got 57 normal mails from
# this sender" counted the spam that had slipped through). A settled mail
# stays in the Spamfilter folder and the spam list; nothing moves or learns.

CAMPAIGN_DAYS = 30
CAMPAIGN_MAILBOXES = 2
CAMPAIGN_PROTECTED = 3      # mail to a shared info@ address reaches two mailboxes by itself
BULK_NAMES = frozenset({"TH_NEWSLETTER", "HAS_LIST_UNSUB", "PRECEDENCE_BULK"})
STRONG_SIGNS = frozenset({
    "TH_BRAND_SPOOF", "URIBL_BLACK", "DBL_SPAM", "DBL_PHISH", "DBL_ABUSE_PHISH", "DBL_ABUSE_MALWARE",
    "PH_SURBL_MULTI", "CRACKED_SURBL"})
PERSONAL_NAMES = frozenset({"TH_KNOWN_CONTACT", "TH_REPLY", "TH_REPLY_THREAD", "TH_FORCE_UNVERIFIED"})
PROVIDER_JUNK = "provider_junk"
_LURE_NAMES = frozenset({"TH_LURE_SUBJECT", "TH_LURE_SUBJECT_STRONG", "TH_LURE_COMBO", "TH_PAY_PHISH",
                         "TH_SUBJECT_BRAND", "TH_FROM_NAME_HOMOGLYPH", "TH_NEW_DOMAIN"})
# A sign-in code, an order, a receipt: the mail people miss most when it is
# caught by mistake, so the AI or a campaign alone never settles it.
_TRANSACTIONAL_RE = re.compile(
    r"(?i)(\b(?:login|engangs|bekræftelses|sikkerheds|aktiverings)-?koden?\b|\b(?:adgangskode|password|passcode|"
    r"verification|verify|bekræft din|security code|one-time|sign-?in)\b|\bordre(?:bekræftelse|nummer|nr)?\b|"
    r"\border (?:confirmation|number|no|#)|\b(?:kvittering|receipt|faktura|invoice|booking|reservation|licens|license|"
    r"forsendelse|sendt din|afsendt|shipped|delivery|leveret|levering af)\b)")


def transactional(subject: Any, names: Iterable[str]) -> bool:
    """A code, order or receipt with a DMARC pass and no phishing sign."""
    names = set(names or ())
    return bool(names & DMARC_PASS and not names & (STRONG_SIGNS | _LURE_NAMES)
                and _TRANSACTIONAL_RE.search(str(subject or "")))


def own_domain(sender: Any, user: Any) -> bool:
    own = str(user or "").rpartition("@")[2].strip().lower()
    dom = _address(str(sender or "")).rpartition("@")[2]
    return bool(own and dom and (dom == own or dom.endswith("." + own)))


def campaign_senders(conn: sqlite3.Connection, now: int, *, days: int = CAMPAIGN_DAYS) -> dict[str, int]:
    """{sender key: number of mailboxes} for senders caught in at least
    CAMPAIGN_MAILBOXES mailboxes in the last `days` that no mailbox ever kept
    a mail from and nobody released. Repeats in ONE mailbox do not count: that
    may be a real sender caught by mistake again and again. Never raises."""
    boxes: dict[str, set[str]] = {}
    good: set[str] = set()
    try:
        for account, sender, action, verdict, ts in conn.execute(
                "SELECT account, sender, our_action, user_verdict, "
                "COALESCE(scanned_at, received_at, first_seen) FROM messages"):
            key = sender_key(sender)
            if key is None or action == PROVIDER_JUNK:
                continue
            if verdict == "ham" or action in HAM_ACTIONS:
                good.add(key)
            elif verdict == "spam" or action in CAUGHT_ACTIONS:
                if ts is not None and int(ts) >= now - days * 86400:
                    boxes.setdefault(key, set()).add(str(account))
            else:
                good.add(key)
    except (sqlite3.Error, TypeError, ValueError):
        return {}
    return {k: len(v) for k, v in boxes.items() if k not in good and len(v) >= CAMPAIGN_MAILBOXES}


def settled(*, sender: Any, subject: Any, action: Any, rule_hit: Any, names: Iterable[str], user: Any,
            judged: Iterable[str], campaigns: Mapping[str, int], ai_spam: bool, ai_ham: bool) -> str:
    """Why nobody needs to look at a caught mail ('' = offer it). Pure.

    'rule'      a block rule caught it (a person already decided)
    'ad'        an advertisement in the provider's own spam folder
    'judged'    a person called the sender spam and nobody released it
    'sign'      brand spoofing or a link on a strong blocklist
    'ai'        the local AI is sure it is spam or phishing
    'campaign'  the same unknown sender is caught in several mailboxes
    Mail from a contact, a reply, the own domain or an unverified 'Altid
    igennem' sender is always offered; so are codes, orders and receipts
    unless a person or a strong sign decided."""
    names = set(names or ())
    if str(rule_hit or "").startswith("block:"):
        return "rule"
    important = transactional(subject, names)
    if str(action or "") == PROVIDER_JUNK and names & BULK_NAMES and not important:
        return "ad"
    if names & PERSONAL_NAMES or own_domain(sender, user):
        return ""
    if already_judged(sender, judged):
        return "judged"
    if names & STRONG_SIGNS:
        return "sign"
    if important or ai_ham:
        return ""
    if ai_spam:
        return "ai"
    need = CAMPAIGN_PROTECTED if "TH_PROTECTED_RCPT" in names else CAMPAIGN_MAILBOXES
    if campaigns.get(sender_key(sender) or "", 0) >= need:
        return "campaign"
    return ""
