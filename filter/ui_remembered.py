"""2.23.0: "Tjek disse: afsendere, du har kaldt spam før" (remembered.py).

New mail from a sender a person called spam in the same mailbox is mostly
caught by itself. Two kinds still want one look, shown here ONCE PER SENDER
and mailbox instead of mail by mail:

  * 'lav' / 'kontakt': it looks like ordinary mail (far under the threshold,
    or from somebody the mailbox writes with), so the filter delivered it;
  * 'kant': caught only because of the earlier verdict, on the edge.

"Spam – bloker afsender" moves the delivered mails to the Spamfilter folder,
confirms the caught ones as spam and blocks the sender for that mailbox, so
the question never comes back. "Ikke spam" releases / keeps them, and the
release makes the filter forget the sender (remembered.remembered()).
Administrators only, like the other Tjek disse cards for rules.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any

from flask import request

import dashboard as ui
import judged
import remembered
import ui_kit as kit
from ui_kit import h

log = logging.getLogger("ui_remembered")
app = ui.app

DAYS = 30
MAX_SHOWN = 12
MAX_MAILS = 200      # per decision
WHY_TEXT = {
    "lav": "Den nye mail ligner almindelig post, så filteret har ladet den komme ind.",
    "kontakt": "Postkassen skriver med afsenderen, så filteret har ladet den komme ind.",
    "kant": "Den nye mail lå lige under grænsen og blev fanget, fordi afsenderen er kaldt spam før.",
}


def _actor() -> str:
    return str((ui.current_user() or {}).get("name", ""))


def _pattern(key: str) -> str:
    """judged.sender_key -> the sender rule pattern ('@domain' / address)."""
    kind, _, value = key.partition(":")
    return "@" + value if kind == "dom" else value


def _where(r: Any) -> str:
    """'junk' / 'inbox' / 'newsletters' (ui_mail._location)."""
    import ui_mail  # noqa: PLC0415 - registered before this module

    acc = ui.account_by_name(str(r["account"]))
    return ui_mail._location(r, acc) if acc is not None else "gone"


def groups(selected: str = "", *, account: str | None = None, key: str | None = None) -> list[dict[str, Any]]:
    """Open groups: [{account, key, why, n, last_at, sender, subject, items:[(mid, folder, action)]}],
    newest first. `account`/`key` narrow it to one group (the POST)."""
    since = int(time.time()) - DAYS * 86400
    sql = ("SELECT account, message_id, sender, subject, symbols, current_folder, our_action, "
           "COALESCE(scanned_at, received_at, first_seen) AS ts FROM messages "
           "WHERE symbols LIKE '%TH_USER_JUDGED%' AND user_verdict IS NULL AND current_folder != 'gone' "
           "AND COALESCE(scanned_at, received_at, first_seen) >= ?")
    args: list[Any] = [since]
    scope = account or selected
    if scope:
        sql += " AND account=?"
        args.append(scope)
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for r in ui.query(sql + " ORDER BY ts DESC LIMIT 2000", args):
        try:
            syms = json.loads(r["symbols"] or "[]")
        except (TypeError, ValueError):
            continue
        why = remembered.needs_look(syms if isinstance(syms, list) else [])
        k = judged.sender_key(r["sender"])
        if not why or not k or (key is not None and k != key):
            continue
        if not ui.can("release", str(r["account"])):
            continue
        g = out.setdefault((str(r["account"]), k), {
            "account": str(r["account"]), "key": k, "why": why, "n": 0, "last_at": r["ts"],
            "sender": r["sender"], "subject": r["subject"], "items": []})
        g["n"] += 1
        if len(g["items"]) < MAX_MAILS:
            g["items"].append((str(r["message_id"]), _where(r)))
        if why != "kant":
            g["why"] = why  # a delivered mail is the bigger question
    return sorted(out.values(), key=lambda g: -(g["last_at"] or 0))


def _form(g: dict[str, Any], decision: str, label: str, *, icon: str, tone: str = "", kind: str = "secondary",
          confirm: str = "", here: str = "/spam") -> str:
    attrs = ""
    if confirm:
        attrs = kit.confirm_attrs(label + "?", confirm, confirm=label, tone="danger" if tone == "bad" else "primary")
    inner = (kit.hidden("account", g["account"]) + kit.hidden("key", g["key"]) + kit.hidden("decision", decision)
             + kit.hidden("next", here) + kit.button(label, kind=kind, icon=icon, tone=tone, size="sm", attrs=attrs))
    return kit.post_form("/spam/remembered", inner, cls="inline-form")


def _row(g: dict[str, Any], here: str) -> str:
    acc = ui.account_label(g["account"])
    name, addr = kit.sender_parts(g["sender"])
    pattern = _pattern(g["key"])
    who = name or addr or pattern
    n = int(g["n"])
    count = "1 ny mail" if n == 1 else f"{kit.fmt_int(n)} nye mails"
    subject = (g["subject"] or "").strip() or "(intet emne)"
    btns = (_form(g, "spam", "Spam – bloker afsender", icon="ban", tone="bad", here=here,
                  confirm=f"Mailene flyttes til Spamfilter-mappen, og {pattern} blokeres i {acc}. Andre postkasser "
                          "påvirkes ikke, og intet slettes.")
            + _form(g, "ham", "Ikke spam", icon="undo", here=here,
                    confirm=f"Mailene fra {pattern} lægges i indbakken i {acc}, og filteret glemmer, at "
                            "afsenderen er kaldt spam."))
    return (f'<li class="review-row" data-row="remembered:{h(g["account"])}:{h(g["key"])}">'
            f'<div class="review-main"><span class="review-who"><b>{h(who)}</b> '
            f'<span class="mail-addr">{h(pattern)}</span> {kit.badge(count, "info")}</span>'
            f'<span class="review-subj">Seneste: {h(subject)}</span>'
            f'<span class="review-subj faint">{h(WHY_TEXT.get(g["why"], ""))}</span>'
            f'<span class="review-meta"><time datetime="{kit.iso_ts(g["last_at"])}">'
            f'{h(kit.fmt_ts(g["last_at"]))}</time>{kit.chip(acc, "neutral")}</span></div>'
            f'<div class="review-actions">{btns}</div></li>')


def section(selected: str = "", here: str = "/spam") -> str:
    """The admin card under Tjek disse ('' when nothing is open)."""
    if not ui.is_admin():
        return ""
    try:
        items = groups(selected)
    except Exception as ex:  # noqa: BLE001 - a hint must never break the page
        log.warning("remembered senders failed: %s", type(ex).__name__)
        return ""
    if not items:
        return ""
    more = len(items) - MAX_SHOWN
    rows = "".join(_row(g, here) for g in items[:MAX_SHOWN])
    foot = f'<p class="review-more faint">+ {kit.fmt_int(more)} afsendere mere.</p>' if more > 0 else ""
    return ('<section class="card review-card" id="kaldt-spam" aria-labelledby="ks-title">'
            f'<div class="review-head"><span class="review-icon">{kit.icon("shield-alert")}</span><div>'
            f'<h2 class="card-title" id="ks-title">Tjek disse: afsendere, du har kaldt spam før '
            f'<span class="badge tone-info">{kit.fmt_int(len(items))}</span></h2>'
            '<p class="card-sub">Resten fra disse afsendere fanger filteret selv. Svar én gang pr. afsender, '
            "så husker filteret det.</p></div></div>"
            f'<ul class="review-list">{rows}</ul>{foot}</section>')


@app.post("/spam/remembered")
@ui.admin_required
def remembered_action():
    account = (request.form.get("account") or "").strip()[:128]
    key = (request.form.get("key") or "").strip().lower()[:300]
    decision = request.form.get("decision") or ""
    back = ui.safe_next(request.form.get("next") or "", "/spam")
    if decision not in ("spam", "ham") or not key.startswith(("dom:", "addr:")):
        return ui.respond("Ukendt handling.", ok=False, next_url=back)
    if not ui.can("release", account):
        return ui.respond("Afsenderen findes ikke længere her.", ok=False, next_url=back, status=404)
    found = groups(account=account, key=key)
    if not found:
        return ui.respond("Det er allerede afgjort.", ok=False, next_url=back)
    import ui_mail  # noqa: PLC0415 - registered before this module

    actor = _actor()
    pattern = _pattern(key)
    in_junk = [m for m, where in found[0]["items"] if where == "junk"]
    elsewhere = [m for m, where in found[0]["items"] if where in ("inbox", "newsletters")]
    if decision == "spam":
        refusal = ui_mail.rule_refusal(account, "block", pattern)
        if refusal is not None:
            return ui.respond(refusal[1], ok=False, next_url=back, status=403)
    plan = (("learn_spam", in_junk), ("mark_spam", elsewhere)) if decision == "spam" else \
        (("release", in_junk), ("learn_ham", elsewhere))
    ok = failed = 0
    for verb, ids in plan:
        if not ids:
            continue
        for res in ui_mail._call_mail_action(account, ids, verb, actor, is_admin=True):
            if res.get("ok"):
                ok += 1
            else:
                failed += 1
    extra = ""
    if decision == "spam":
        try:
            ui.engine.add_sender_rule(ui.db(), account, pattern, "block",
                                      "Kaldt spam igen fra Tjek disse", actor)
            ui.db().commit()
            extra = f" {pattern} er blokeret i {ui.account_label(account)}."
        except Exception as ex:  # noqa: BLE001
            log.error("add_sender_rule failed: %s", type(ex).__name__)
            extra = " Afsenderen kunne ikke blokeres."
    remembered.forget_cache()
    ui.audit("remembered_" + decision, account, "ok" if not failed else "failed",
             detail=f"{pattern} ok={ok} failed={failed}")
    done = "flyttet til spam" if decision == "spam" else "lagt tilbage som rigtig post"
    text = f"{kit.fmt_int(ok)} {'mail' if ok == 1 else 'mails'} {done}.{extra}"
    if failed:
        text += f" {kit.fmt_int(failed)} kunne ikke flyttes."
    return ui.respond(text, ok=failed == 0 or ok > 0, next_url=back, reload=True)
