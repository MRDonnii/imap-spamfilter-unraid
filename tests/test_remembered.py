"""2.23.0: the filter remembers senders a person called spam (remembered.py),
caught mail it is sure about needs nothing (ui_mail.decided_spam), and the
rest is asked once per sender in Tjek disse (ui_remembered)."""

from __future__ import annotations

import time

from fakes_ui import csrf_of, insert_message, login, post
from fakes_ui_admin import make_admin_env

import remembered
import ui_mail

NOW = int(time.time())
CAUGHT = {"our_score": 9.0, "our_action": "moved_to_junk", "current_folder": "Spamfilter"}   # threshold 8.0


def _spam(conn, account, mid, sender, **kw):
    insert_message(conn, account, mid, **{"sender": sender, "user_verdict": "spam", "verdict_by": "Donnii",
                                          "verdict_at": NOW - 3600, **CAUGHT, **kw})


# --------------------------------------------------------------- remembered()

def test_remembered_counts_a_persons_verdicts_in_the_same_mailbox(tmp_path, monkeypatch):
    e = make_admin_env(tmp_path, monkeypatch)
    _spam(e.conn, "bynet", "<a1@x>", "Zoo <a@zoo.example>")
    _spam(e.conn, "bynet", "<a2@x>", "Zoo <b@mail.zoo.example>")
    _spam(e.conn, "molt", "<m1@x>", "Other <o@other.example>")
    insert_message(e.conn, "bynet", "<auto@x>", sender="c@auto.example", user_verdict="spam", **CAUGHT)  # no person
    old = NOW - 400 * 86400
    _spam(e.conn, "bynet", "<old@x>", "d@old.example", verdict_at=old)
    e.conn.commit()
    assert remembered.remembered(e.conn, "bynet", NOW) == {"dom:zoo.example": 2}
    assert remembered.remembered(e.conn, "molt", NOW) == {"dom:other.example": 1}


def test_a_release_anywhere_makes_the_filter_forget(tmp_path, monkeypatch):
    e = make_admin_env(tmp_path, monkeypatch)
    _spam(e.conn, "bynet", "<a1@x>", "a@shop.example")
    insert_message(e.conn, "molt", "<h1@x>", sender="b@shop.example", our_action="manual_release")
    _spam(e.conn, "bynet", "<f1@x>", "Ole <ole1234@gmail.com>")
    insert_message(e.conn, "bynet", "<f2@x>", sender="Anden <anden@gmail.com>", user_verdict="ham")
    e.conn.commit()
    # freemail is remembered per address: another gmail user's release does not count
    assert remembered.remembered(e.conn, "bynet", NOW) == {"addr:ole1234@gmail.com": 1}


# ----------------------------------------------------------------- symbol()

KNOWN = {"dom:zoo.example": 2}


def _sym(final, names=(), threat=None, thr=7.0):
    return remembered.symbol(KNOWN, "Zoo <x@zoo.example>", final, thr, frozenset(names), threat)


def test_bands_over_edge_low_and_contact():
    assert _sym(8.0) == {"n": "TH_USER_JUDGED", "s": 0.0, "o": ["2", "fanget"]}
    assert _sym(5.5) == {"n": "TH_USER_JUDGED", "s": 4.0, "o": ["2", "auto"]}       # 1.5 under: caught
    assert _sym(5.0)["o"][1] == "auto"                                                  # exactly 2.0 under
    assert _sym(3.5) == {"n": "TH_USER_JUDGED", "s": 4.0, "o": ["2", "kant"]}       # caught + one look
    assert _sym(3.0)["o"][1] == "kant" and 3.0 + _sym(3.0)["s"] >= 7.0              # still over the line
    assert _sym(2.9) == {"n": "TH_USER_JUDGED_LOW", "s": 0.0, "o": ["2", "lav"]}    # looks normal: delivered
    assert _sym(6.0, names={"TH_KNOWN_CONTACT"}) == {"n": "TH_USER_JUDGED_LOW", "s": 0.0, "o": ["2", "kontakt"]}


def test_no_symbol_for_threats_or_unknown_senders():
    assert _sym(6.0, threat="phishing") is None
    assert remembered.symbol(KNOWN, "y@other.example", 6.0, 7.0, frozenset(), None) is None
    assert remembered.symbol(KNOWN, None, 6.0, 7.0, frozenset(), None) is None


def test_needs_look_and_decided_read_the_stored_symbols():
    look = lambda why: [{"n": "X", "s": 1.0}, {"n": "TH_USER_JUDGED", "s": 4.0, "o": ["1", why]}]  # noqa: E731
    assert remembered.needs_look(look("kant")) == "kant" and not remembered.decided(look("kant"))
    assert remembered.needs_look(look("auto")) == "" and remembered.decided(look("auto"))
    assert remembered.needs_look([{"n": "TH_USER_JUDGED_LOW", "s": 0, "o": ["1", "lav"]}]) == "lav"
    assert remembered.needs_look([{"n": "TH_USER_JUDGED_TRIAL", "s": 0, "o": ["1", "lav"]}]) == ""
    assert not remembered.decided([]) and remembered.needs_look(None) == ""


def test_the_engine_hook_follows_fra_prov_til(monkeypatch):
    import filter as engine
    import trialmode

    class _Db:
        conn = None

    class _Acc:
        name = "bynet"

    monkeypatch.setattr(remembered, "cached", lambda conn, key, account: dict(KNOWN))
    for mode, want in (("on", ("TH_USER_JUDGED", 4.0)), ("shadow", ("TH_USER_JUDGED_TRIAL", 0.0)), ("off", None)):
        monkeypatch.setattr(trialmode, "mode", lambda conn, feature, m=mode: m)
        sym = engine.remembered_symbol(_Db(), _Acc(), "x@zoo.example", 5.5, 7.0, frozenset(), None)
        assert (None if sym is None else (sym["n"], sym["s"])) == want, mode
    assert trialmode.DEFAULTS["remember"] == "on"


# -------------------------------------------------------------- decided rows

def test_decided_spam_rows():
    row = lambda **kw: {"our_action": "moved_to_junk", "our_score": 9.0, "symbols": "[]", **kw}  # noqa: E731
    assert not ui_mail.decided_spam(row(), 8.0)                                  # an ordinary catch
    assert not ui_mail.decided_spam(row(our_score=23.5), 8.0)                    # high score alone is not a decision
    assert ui_mail.decided_spam(row(rule_hit="block:12"), 8.0)
    assert ui_mail.decided_spam(row(user_verdict="spam"), 8.0)
    assert ui_mail.decided_spam(row(symbols='[{"n":"TH_USER_JUDGED","s":4,"o":["2","auto"]}]'), 8.0)
    assert not ui_mail.decided_spam(row(symbols='[{"n":"TH_USER_JUDGED","s":4,"o":["2","kant"]}]'), 8.0)
    assert not ui_mail.decided_spam(row(our_action="none", our_score=20.0), 8.0)
    assert not ui_mail.decided_spam(row(user_verdict="ham", rule_hit="block:1"), 8.0)


def _env(tmp_path, monkeypatch):
    e = make_admin_env(tmp_path, monkeypatch)
    _spam(e.conn, "bynet", "<old@x>", "Zoo <a@zoo.example>")
    auto = [{"n": "TH_USER_JUDGED", "s": 4.0, "o": ["1", "auto"]}]
    insert_message(e.conn, "bynet", "<auto@x>", sender="Zoo <b@zoo.example>", subject="Fanget af sig selv",
                   symbols=auto, **CAUGHT)
    insert_message(e.conn, "bynet", "<low1@x>", sender="Zoo <c@zoo.example>", subject="Ligner post 1",
                   our_score=0.5, symbols=[{"n": "TH_USER_JUDGED_LOW", "s": 0.0, "o": ["1", "lav"]}])
    insert_message(e.conn, "bynet", "<edge@x>", sender="Zoo <d@zoo.example>", subject="Paa kanten",
                   symbols=[{"n": "TH_USER_JUDGED", "s": 4.0, "o": ["1", "kant"]}], **CAUGHT)
    insert_message(e.conn, "bynet", "<plain@x>", sender="Ny <n@ny.example>", subject="Almindelig fangst", **CAUGHT)
    e.conn.commit()
    c = e.app.test_client()
    assert login(c).status_code == 302
    return e, c


def _row_of(html: str, mid: str) -> str:
    key = ui_mail._key("bynet", mid)
    part = html[html.index(f'data-row="{key}"'):]
    return part[:part.index("</li>")]


def test_spam_page_shows_decided_rows_without_buttons_and_one_group_per_sender(tmp_path, monkeypatch):
    e, c = _env(tmp_path, monkeypatch)
    html = c.get("/spam").get_data(as_text=True)
    auto = _row_of(html, "<auto@x>")
    assert "Afgjort" in auto and 'value="learn_spam"' not in auto and 'value="release"' in auto  # Frigiv stays
    assert 'data-swipe-left' not in auto and "data-swipe-right" in auto
    plain = _row_of(html, "<plain@x>")
    assert "Afgjort" not in plain and 'value="learn_spam"' in plain
    card = html[html.index('id="kaldt-spam"'):]
    card = card[:card.index("</section>")]
    assert card.count('class="review-row"') == 1                       # zoo.example once, low + edge together
    assert "2 nye mails" in card and "@zoo.example" in card and "almindelig post" in card
    review = html[html.index('id="tjek"'):]
    review = review[:review.index("</section>")]
    assert "Paa kanten" not in review                                    # not twice


def test_spam_decision_moves_confirms_and_blocks(tmp_path, monkeypatch):
    e, c = _env(tmp_path, monkeypatch)
    c.get("/spam")
    r = post(c, "/spam/remembered", {"account": "bynet", "key": "dom:zoo.example", "decision": "spam",
                                     "next": "/spam", "csrf": csrf_of(c)}).get_json()
    assert r["ok"], r
    by_action = {(a, tuple(ids)) for _acc, ids, a, _who in e.services.calls}
    assert ("mark_spam", ("<low1@x>",)) in by_action and ("learn_spam", ("<edge@x>",)) in by_action
    rules = e.conn.execute("SELECT kind, pattern FROM sender_rules WHERE account='bynet'").fetchall()
    assert ("block", "@zoo.example") in [tuple(x) for x in rules]
    assert 'id="kaldt-spam"' not in c.get("/spam").get_data(as_text=True)


def test_ham_decision_releases_and_forgets(tmp_path, monkeypatch):
    e, c = _env(tmp_path, monkeypatch)
    c.get("/spam")
    r = post(c, "/spam/remembered", {"account": "bynet", "key": "dom:zoo.example", "decision": "ham",
                                     "next": "/spam", "csrf": csrf_of(c)}).get_json()
    assert r["ok"], r
    by_action = {(a, tuple(ids)) for _acc, ids, a, _who in e.services.calls}
    assert ("learn_ham", ("<low1@x>",)) in by_action and ("release", ("<edge@x>",)) in by_action
    assert remembered.remembered(e.conn, "bynet", NOW) == {}
    assert not e.conn.execute("SELECT 1 FROM sender_rules WHERE account='bynet' AND kind='block'").fetchall()


def test_decision_refuses_unknown_input(tmp_path, monkeypatch):
    e, c = _env(tmp_path, monkeypatch)
    c.get("/spam")
    for form in ({"account": "bynet", "key": "dom:zoo.example", "decision": "delete"},
                 {"account": "bynet", "key": "zoo.example", "decision": "spam"},
                 {"account": "bynet", "key": "dom:nothing.example", "decision": "spam"}):
        r = post(c, "/spam/remembered", {**form, "next": "/spam", "csrf": csrf_of(c)}).get_json()
        assert not r["ok"], form
    assert not e.services.calls
