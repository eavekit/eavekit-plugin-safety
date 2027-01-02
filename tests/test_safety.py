import base64
import logging
from types import SimpleNamespace

import pytest
from conftest import KEY
from eavekit import Kit, KitError, Refuse, check, i18n, testing
from sqlalchemy import delete, insert, select, text, update
from sqlalchemy.exc import DBAPIError

from eavekit_safety import Safety, service, store
from eavekit_safety.text import T
from eavekit_safety.vault import Unreadable, Vault

ME = SimpleNamespace(id=7)


@pytest.fixture
def safety(lab):
    return lab.kit.service("safety")


# ---------- 加密 ----------
def test_same_as_the_old_site():
    """从晴窗搬来的。换上这个插件，以前存的密文要解得开，指纹要一样，不然草稿、邮箱、封禁全对不上。"""
    vault = Vault(b"t" * 40, prefix="sunpane")
    assert vault.tag("ip", "1.2.3.4") == "21fe4694af98e047ae6c0cc3d457d11f"
    assert vault.open("writing.draft", "gAAAAABrLhAso-kiHgWdJCjCK5DgVb6utrltDTvYerRHxU-SNNydTFlh5tv9X5eIGfOHaaEP0UbMAc5oX4YzXEHoxewcSa3muw==") == "旧草稿"


def test_one_key_for_each_use(caplog):
    vault, other = Vault(KEY), Vault(b"x" * 32)
    sealed = vault.seal("a", "密钥")
    assert vault.open("a", sealed) == "密钥" and vault.seal("a", "") == vault.open("a", "") == ""
    assert vault.tag("a", "1") == vault.tag("a", "1") != vault.tag("b", "1")
    for use, bad in (("b", sealed), ("a", other.seal("a", "密钥")), ("a", "乱写的")):
        caplog.clear()
        with caplog.at_level(logging.WARNING), pytest.raises(Unreadable):
            vault.open(use, bad)
        assert "密钥" not in caplog.text.replace("主密钥", "")


def test_one_home_is_one_source():
    """一户人家有整段 /64，换着地址来也算同一个。站点合并过的、以前的 IPv4，算出来不能变。"""
    tag = lambda ip: Vault(b"t" * 40, prefix="sunpane").tag("ip", ip)
    assert tag("2001:db8:1:1::5") == tag("2001:0DB8:1:1:ffff::") == tag("2001:db8:1:1::/64") == "5edb595f4c8407770ba8012634a1739f"
    assert tag("2001:db8:1:2::5") != tag("2001:db8:1:1::5")
    assert tag("::ffff:1.2.3.4") == tag("1.2.3.4") == "21fe4694af98e047ae6c0cc3d457d11f"
    assert Vault(KEY).tag("mail", "2001:db8::5") != Vault(KEY).tag("mail", "2001:db8::6")  # 别的用途原样算


def test_ways_to_write_the_key():
    """--new-key 写的文件末尾可能有换行；报错里不能带着密钥。"""
    raw = bytes(range(250, 256)) + b"k" * 26
    want = Vault(raw).tag("a", "1")
    for key in (base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode(), base64.b64encode(raw).decode() + "\n"):
        assert Vault(key).tag("a", "1") == want
    with pytest.raises(ValueError) as error:
        Vault("very-secret-but-wrong")
    assert "very-secret" not in str(error.value)


def test_same_as_host_audit(lab, safety):
    """框架把 Host.audit 原样转过来，参数的顺序和意思要一样。"""
    with lab.site.session() as db:
        safety.audit(db, ME, "a", "对象", "细节", object())
        safety.audit(db, None, "b")
        db.commit()
        last, first = safety.history(db)[:2]
    assert (first["actor"], first["target"], first["detail"]) == ("7", "对象", {"text": "细节"})
    assert (last["actor"], last["target"], last["detail"]) == ("system", "", {})


def test_change_the_key():
    """换了主密钥，旧的还解得开，新封的只有新钥匙能开。"""
    before, now = Vault(KEY), Vault(b"n" * 32, [KEY])
    assert now.open("a", before.seal("a", "旧的")) == "旧的"
    with pytest.raises(Unreadable):
        before.open("a", now.seal("a", "新的"))


# ---------- 封禁 ----------
def test_three_strikes(lab, safety):
    for mode, stopped in (("watch", False), ("enforce", True)):
        lab.site.stored["safety_ban"] = mode
        with lab.site.session() as db:
            for n in range(5):
                safety.strike(db, mode, "刷屏")
                assert safety.banned(db, mode) == (stopped and n >= 2)
            db.commit()
            assert [b["enforced"] for b in safety.bans(db) if b["who"] == mode[:6]] == [stopped]  # 封着的时候不再加一条
            assert not safety.banned(db, "别人")
    with lab.site.session() as db:
        assert safety.today(db) == {"刷屏": 10}


def test_seen_before_can_still_be_banned(lab, safety):
    """只记录时记过的来源，后来开了真封，照样封得住，只多一条，只记录的那条不再列出来。"""
    with lab.site.session() as db:
        for _ in range(3):
            safety.strike(db, "t", "x")
        lab.site.stored["safety_ban"] = "enforce"
        for _ in range(6):
            safety.strike(db, "t", "x")
        assert safety.banned(db, "t") and len(safety.bans(db)) == 1 and len(safety.past(db, ["t"])["t"]) == 2


def test_wrong_key_does_not_start(lab):
    lab.kit.stop()
    for wrong in (Safety(b"z" * 32), Safety(KEY, prefix="other")):
        with pytest.raises(KitError, match="prefix"):
            Kit(lab.site, [wrong]).start()
    changed = Kit(lab.site, [Safety(b"z" * 32, old=[KEY])])
    changed.start()
    changed.stop()


def test_longer_each_time(lab, safety):
    with lab.site.session() as db:
        first, second = safety.ban(db, "a", "x"), safety.ban(db, "a", "x")
        assert second["until"] > first["until"] + 1000


def test_never_ban_my_own_address(make):
    lab = make(allow=["1.2.3.4"])
    lab.site.stored["safety_ban"] = "enforce"
    safety, tag = lab.kit.service("safety"), lab.kit.service("vault").tag("ip", "1.2.3.4")
    with lab.site.session() as db:
        for _ in range(9):
            safety.strike(db, tag, "刷屏")
        assert safety.bans(db) == [] and not safety.banned(db, tag)
        safety.ban(db, tag, "手滑", ME)
        assert not safety.banned(db, tag)


def test_lift(lab, safety):
    lab.site.stored["safety_ban"] = "enforce"
    with lab.site.session() as db:
        bid = safety.ban(db, "a" * 32, "刷屏")["id"]
        db.commit()
    path = f"/safety/bans/{bid}/lift"
    assert [lab.client(who).post(path).status_code for who in (None, "", "safety:read")] == [401, 403, 403]
    me = lab.client("safety:read safety:lift")
    assert me.get("/safety/bans").json()["enforce"] is True
    [shown] = me.get("/safety/bans").json()["items"]
    assert shown["who"] == "a" * 6 and "a" * 7 not in me.get("/safety/bans").text  # 不给整个指纹
    assert me.post(path).json() == {"ok": True} and me.post("/safety/bans/nope/lift").status_code == 404
    assert me.get("/safety/bans").json()["items"] == []
    with lab.site.session() as db:
        assert not safety.banned(db, "a" * 32)
    assert [(r["actor"], r["action"]) for r in me.get("/safety/log").json()["items"]] == [("1", "ban.lift"), ("system", "ban.add")]


def test_lift_needs_a_fresh_check(lab):
    lab.site.capabilities, lab.site.verified = frozenset({"step_up"}), False
    assert lab.client("safety:lift").post("/safety/bans/x/lift").status_code == 428


def test_sweep(lab, safety):
    with lab.site.session() as db:
        safety.strike(db, "旧", "x")
        safety.ban(db, "旧", "x")
        db.execute(update(store.event).values(at=0))
        db.execute(update(store.ban).values(until=0))
        safety.strike(db, "新", "x")
        db.commit()
        lab.kit.run_tasks(db)
        assert db.scalars(select(store.event.c.ip_tag)).all() == ["新"] and not db.scalars(select(store.ban.c.id)).all()
        assert len(safety.history(db)) == 1


# ---------- 操作记录 ----------
def test_log_cannot_be_changed(lab, safety):
    with lab.site.session() as db:
        safety.audit(db, "owner", "post.new", "a1", {"title": "标题"})
        db.commit()
        for bad in (update(store.log).values(actor="别人"), delete(store.log), text("UPDATE audit_log SET target = ''")):
            with pytest.raises(DBAPIError, match="append-only"):
                db.execute(bad)
            db.rollback()
        [row] = safety.history(db)
        assert (row["actor"], row["target"], row["detail"]) == ("owner", "a1", {"title": "标题"}) and row["at"] > 0


def test_log_pages(lab, safety):
    with lab.site.session() as db:
        db.execute(insert(store.log), [{"actor": "a", "action": "x", "target": str(n), "detail": {}} for n in range(60)])
        db.commit()
    me = lab.client("safety:read")
    first = me.get("/safety/log").json()["items"]
    rest = me.get(f"/safety/log?before={first[-1]['id']}").json()["items"]
    assert [int(r["target"]) for r in first + rest] == list(range(59, -1, -1))


def test_take_over_an_old_site(lab):
    """老站点已经有这三张表和触发器，再接一次不报错，记录还在。"""
    with lab.site.session() as db:
        db.execute(text("DELETE FROM plugin_migrations"))
        db.commit()
    lab.kit.prepare()
    test_log_cannot_be_changed(lab, lab.kit.service("safety"))


def test_functions_do_not_commit(lab, safety):
    with lab.site.session() as db, check.no_commit(db):
        for _ in range(3):
            safety.strike(db, "a", "x")
        safety.lift(db, safety.bans(db)[0]["id"], ME)
        service.sweep(db, 1)


def test_settings_are_checked(lab):
    assert lab.kit.clean_setting("safety_ban", "watch") == ("watch", True) and lab.kit.clean_setting("safety_ban", "enforce") == ("enforce", False)
    for key, bad in (("safety_ban", "off"), ("safety_days", 0), ("safety_days", 10**9)):
        with pytest.raises(Refuse):
            lab.kit.clean_setting(key, bad)


def test_start_failure_in_english(tmp_path):
    """起不来的原因也有英文，里面不带密钥。"""
    for key, why in ((b"short", "too short"), ("not-a-key", "isn't valid")):
        with pytest.raises(KitError) as e:
            Kit(testing.Site(tmp_path), [Safety(key)])
        said = i18n.local(e.value.why, "en")
        assert str(e.value).startswith("安全防护：主密钥") and said.startswith("Safeguards: the master key") and why in said and "not-a-key" not in said


def test_in_english(tmp_path):
    """可疑行为、封禁原因和日志存中文，英文另存，按看的人换。以前存的只有中文，照样显示。"""
    with testing.lab(tmp_path, Safety(KEY)) as lab:
        lab.site.languages = ("zh-CN", "en")
        safety, why = lab.kit.service("safety"), T("much.ban")
        with lab.site.session() as db:
            for _ in range(3):
                safety.strike(db, "a", why)
            safety.ban(db, "b", "手滑", ME)
            assert safety.find(db, ["a"])["a"]["reason"] == "封禁的 IP 段过多"
            safety.change(db, safety.find(db, ["b"])["b"]["id"], ME, reason=why)
            safety.audit(db, ME, "x", "", {"name": why, "n": 1})
            safety.audit(db, ME, why, why, why)
            safety.audit(db, ME, why)
            db.commit()
        web, en = lab.client("safety:read"), {"accept-language": "en"}
        bans, log = web.get("/safety/bans", headers=en).json(), web.get("/safety/log", headers=en).json()["items"]
        assert {b["reason"] for b in bans["items"]} == {"Too many banned IP ranges"} and bans["today"] == {"Too many banned IP ranges": 3}
        line = lambda x: (x["action"], x["target"], x["detail"])
        assert line(log[0]) == ("Too many banned IP ranges", "", {}) and line(log[1]) == (*["Too many banned IP ranges"] * 2, {"text": "Too many banned IP ranges"})
        log = log[2:]
        assert log[0]["detail"] == {"name": "Too many banned IP ranges", "n": 1} and log[1]["detail"] == {"reason": "Too many banned IP ranges"}
        assert web.get("/safety/bans").json()["today"] == {"封禁的 IP 段过多": 3} and web.get("/safety/log").json()["items"][4]["detail"]["reason"] == "手滑"
