"""2.24.0: judged.settled() - is a caught mail already decided? - and its use in Tjek disse."""

from __future__ import annotations

import time

import pytest
from fakes_ui import insert_message, login
from fakes_ui_admin import make_admin_env

import judged

NOW = int(time.time())


def why(**kw):
    base = {"sender": "Zoo <a@zoo.example>", "subject": "Hej", "action": "moved_to_junk", "rule_hit": None, "names": (),
            "user": "ole@bynet.example", "judged": (), "campaigns": {}, "ai_spam": False, "ai_ham": False}
    return judged.settled(**{**base, **kw})


def test_each_decision_and_the_open_case():
    zoo = {"dom:zoo.example"}
    assert why() == ""
    assert why(rule_hit="block:12") == "rule" and why(rule_hit="allow:1") == ""
    assert why(judged=zoo, names={"TH_PROTECTED_RCPT"}) == "judged"
    assert why(names={"TH_BRAND_SPOOF"}) == "sign" and why(names={"URIBL_BLACK", "DMARC_POLICY_ALLOW"}) == "sign"
    assert why(ai_spam=True) == "ai"
    two, three, info = {"dom:zoo.example": 2}, {"dom:zoo.example": 3}, {"TH_PROTECTED_RCPT"}
    assert why(campaigns=two) == "campaign" and why(campaigns=two, ai_ham=True) == ""
    assert why(campaigns=two, names=info) == "" and why(campaigns=three, names=info) == "campaign"
    assert why(action="provider_junk", names={"HAS_LIST_UNSUB"}) == "ad" and why(action="provider_junk") == ""


@pytest.mark.parametrize("name", ["TH_KNOWN_CONTACT", "TH_REPLY", "TH_REPLY_THREAD", "TH_FORCE_UNVERIFIED"])
def test_personal_mail_is_always_offered(name):
    everything = dict(judged={"dom:zoo.example"}, campaigns={"dom:zoo.example": 5}, ai_spam=True)
    assert why(names={name, "URIBL_BLACK"}, **everything) == ""
    assert why(names={name}, rule_hit="block:1", **everything) == "rule"       # but a person's block rule wins


def test_a_colleague_is_always_offered():
    assert why(sender="Jens <jens@bynet.example>", ai_spam=True, names={"TH_BRAND_SPOOF"}) == ""
    assert why(sender="Jens <jens@notbynet.example>", ai_spam=True) == "ai"


@pytest.mark.parametrize("subject", ["620967 - login-koden til Bilen", "Ordrebekræftelse 8841", "Din kvittering",
                                     "Your invoice for December", "Din licens: kom godt i gang", "Your order #55 shipped"])
def test_codes_orders_and_receipts_are_not_settled_by_the_ai_alone(subject):
    ok = {"DMARC_POLICY_ALLOW"}
    assert why(subject=subject, names=ok, ai_spam=True, campaigns={"dom:zoo.example": 5}) == ""
    assert why(subject=subject, names=ok, judged={"dom:zoo.example"}) == "judged"
    assert why(subject=subject, ai_spam=True) == "ai"                                        # no DMARC pass
    assert why(subject=subject, names=ok | {"TH_BRAND_SPOOF"}, ai_spam=True) == "sign"
    assert why(subject=subject, names=ok | {"TH_LURE_SUBJECT"}, ai_spam=True) == "ai"


def test_campaign_senders(tmp_path, monkeypatch):
    e = make_admin_env(tmp_path, monkeypatch)
    caught = {"our_action": "moved_to_junk", "our_score": 9.0, "current_folder": "Spamfilter"}
    for dom in ("two", "released", "kept"):
        insert_message(e.conn, "bynet", f"<{dom}1@x>", sender=f"a@{dom}.example", **caught)
        insert_message(e.conn, "molt", f"<{dom}2@x>", sender=f"b@{dom}.example", **caught)
    for i in range(4):      # one mailbox only: may be a real sender caught by mistake every time
        insert_message(e.conn, "bynet", f"<c{i}@x>", sender="a@repeat.example", **caught)
    insert_message(e.conn, "molt", "<r@x>", sender="a@released.example", our_action="manual_release")
    insert_message(e.conn, "molt", "<k@x>", sender="a@kept.example", our_action="none")
    e.conn.commit()
    got = judged.campaign_senders(e.conn, NOW + 60)
    assert got.get("dom:two.example") == 2
    assert not set(got) & {"dom:repeat.example", "dom:released.example", "dom:kept.example"}


def test_a_new_customer_writing_to_the_shared_address_is_offered(tmp_path, monkeypatch):
    e = make_admin_env(tmp_path, monkeypatch)
    prot = {"n": "TH_PROTECTED_RCPT", "s": 0.0, "o": ["info@firma.example"]}
    caught = {"our_action": "moved_to_junk", "our_score": 9.0, "current_folder": "Spamfilter"}
    for acc in ("bynet", "molt"):
        insert_message(e.conn, acc, "<c@x>", sender="a@kunde.example", subject="Tilbud paa dronefoto", symbols=[prot], **caught)
        insert_message(e.conn, acc, "<s@x>", sender="a@masse.example", subject="Koeb batterier",
                       symbols=[prot, {"n": "BAYES_SPAM", "s": 4.6}], **caught)
    e.conn.commit()
    c = e.app.test_client()
    assert login(c).status_code == 302
    html = c.get("/spam").get_data(as_text=True)
    card = html[html.index('id="tjek"'):]
    card = card[:card.index("</section>")]
    assert "Tilbud paa dronefoto" in card and "Koeb batterier" not in card


def test_tjek_disse_stops_asking_about_senders_called_spam_before(tmp_path, monkeypatch):
    """The reported case: 'you got N normal mails' kept a sender called spam
    again and again on the list."""
    e = make_admin_env(tmp_path, monkeypatch)
    caught = {"our_action": "moved_to_junk", "our_score": 8.5, "current_folder": "Spamfilter"}
    for s in ("plan", "fresh"):
        insert_message(e.conn, "bynet", f"<n-{s}@x>", sender=f"a@{s}.example", our_action="none", our_score=1.0)
        insert_message(e.conn, "bynet", f"<q-{s}@x>", sender=f"a@{s}.example", subject=f"Emne {s}", **caught)
    insert_message(e.conn, "bynet", "<v@x>", sender="a@plan.example", user_verdict="spam", verdict_by="Donnii",
                   verdict_at=NOW - 3600, **caught)
    e.conn.commit()
    c = e.app.test_client()
    assert login(c).status_code == 302

    def card(url):
        html = c.get(url).get_data(as_text=True)
        part = html[html.index('id="tjek"'):]
        return part[:part.index("</section>")]

    normal, everything = card("/spam"), card("/spam?tjek=alle")
    assert "Emne fresh" in normal and "Emne plan" not in normal and "vises ikke" in normal
    assert "Emne fresh" in everything and "Emne plan" in everything


def test_a_rule_made_after_the_catch_settles_the_earlier_mail(tmp_path, monkeypatch):
    e = make_admin_env(tmp_path, monkeypatch)
    dmarc = [{"n": "DMARC_POLICY_ALLOW", "s": -0.5}]
    for s in ("blocked", "open"):
        insert_message(e.conn, "bynet", f"<{s}@x>", sender=f"a@{s}.example", subject=f"Emne {s}", symbols=dmarc,
                       our_action="moved_to_junk", our_score=8.5, current_folder="Spamfilter")
    e.conn.execute("INSERT INTO sender_rules(account, pattern, kind, created_by, created_at) "
                   "VALUES('*', '@blocked.example', 'block', 'Donnii', ?)", (NOW,))
    e.conn.commit()
    c = e.app.test_client()
    assert login(c).status_code == 302
    html = c.get("/spam").get_data(as_text=True)
    card = html[html.index('id="tjek"'):]
    card = card[:card.index("</section>")]
    assert "Emne open" in card and "Emne blocked" not in card
