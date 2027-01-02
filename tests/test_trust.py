"""白名单、指定时长和按来源查封禁，给安全中心这样的插件用。"""

from types import SimpleNamespace

import pytest
from eavekit import check
from sqlalchemy import delete, select, update

from eavekit_safety import service, store

ME, HOUR = SimpleNamespace(id=7), 3_600_000


@pytest.fixture
def safety(lab):
    lab.site.stored["safety_ban"] = "enforce"
    return lab.kit.service("safety")


def test_trusted_is_never_banned(lab, safety):
    with lab.site.session() as db:
        safety.ban(db, "a", "x")
        assert safety.banned(db, "a")
        assert safety.trust(db, "a", ME) and not safety.trust(db, "a", ME)
        assert not safety.banned(db, "a")
        for _ in range(5):
            safety.strike(db, "a", "wrong")
            safety.strike(db, "b", "wrong")
        assert not safety.banned(db, "a") and safety.banned(db, "b")
        safety.ban(db, "a", "x")  # 直接封也不生效
        assert not safety.banned(db, "a") and safety.trusted(db, ["a", "b"]) == {"a"}


def test_removing_trust_does_not_bring_the_old_ban_back(lab, safety):
    with lab.site.session() as db:
        safety.ban(db, "a", "x")
        safety.trust(db, "a", ME)
        assert safety.distrust(db, "a", ME) and not safety.distrust(db, "a", ME)
        assert not safety.banned(db, "a")
        assert [r.action for r in db.execute(select(store.log).order_by(store.log.c.id))] == ["ban.add", "trust.add", "trust.remove"]


def test_ban_for_a_given_time(lab, safety):
    with lab.site.session() as db:
        got = safety.ban(db, "a", "x", ME, seconds=7 * 86_400)
        assert abs(got["until"] - store.now_ms() - 7 * 24 * HOUR) < 60_000
        safety.lift(db, got["id"], ME)
        assert abs(safety.ban(db, "a", "x")["until"] - store.now_ms() - HOUR) < 60_000  # 不写照旧


def test_find(lab, safety):
    with lab.site.session() as db:
        one, two = safety.ban(db, "a", "x")["id"], safety.ban(db, "b", "y")["id"]
        safety.lift(db, two, ME)
        got = safety.find(db, ["a", "b", "c"])
        assert {k: (v["id"], v["active"]) for k, v in got.items()} == {"a": (one, True), "b": (two, False)}
        db.execute(update(store.ban).values(until=1))
        assert not safety.find(db, ["a"])["a"]["active"]


def test_find_counts_watched_only_while_watching(lab, safety):
    lab.site.stored["safety_ban"] = "watch"
    with lab.site.session() as db:
        safety.ban(db, "a", "x")
        assert safety.find(db, ["a"])["a"]["active"] and not safety.banned(db, "a")
        lab.site.stored["safety_ban"] = "enforce"
        assert not safety.find(db, ["a"])["a"]["active"]


def test_many_at_once(lab, safety):
    with lab.site.session() as db:
        safety.trust(db, "7", ME)
        safety.ban(db, "1100", "x")
        every = [str(n) for n in range(1200)]
        assert safety.trusted(db, every) == {"7"} and set(safety.find(db, every)) == {"1100"}


def test_do_not_commit(lab, safety):
    with lab.site.session() as db, check.no_commit(db):
        safety.trust(db, "a", ME)
        safety.find(db, ["a"])
        safety.distrust(db, "a", ME)


def test_trusted_range(lab, safety):
    with lab.site.session() as db:
        safety.ban(db, "a", "x")
        safety.ban(db, "big", "x", covers=["a", "b", "c"], forever=True)
        assert safety.trust(db, "range", ME, ["a", "b", "b"]) and not safety.trust(db, "range", ME, ["a"])
        safety.trust(db, "b", ME)
        assert [safety.banned(db, t) for t in "abc"] == [False, False, True]
        assert safety.trusts(db, ["a", "b", "c", "range"]) == {"a": ["range"], "b": ["b", "range"], "range": ["range"]}
        for _ in range(5):
            safety.strike(db, "a", "wrong")
        assert [b["tag"] for b in safety.live(db)] == ["big"]  # 段里单独封着的一起解除，也不再另封
        safety.distrust(db, "range", ME)
        assert safety.trusted(db, ["a", "b"]) == {"b"} and [safety.banned(db, t) for t in "abc"] == [True, False, True]
        assert db.execute(select(store.trust_cover)).all() == []


def test_too_many_trusted(lab, safety, monkeypatch):
    monkeypatch.setattr(service, "MOST_COVERED", 3)
    with lab.site.session() as db:
        safety.trust(db, "r", ME, ["a", "b"])
        with pytest.raises(ValueError):
            safety.trust(db, "s", ME, ["c", "d"])


@pytest.mark.parametrize("covers", [[], ["a", "b"]])
def test_ban_made_while_trusted_does_not_come_alive_later(lab, safety, covers):
    """判定和加白名单撞在一起，封禁晚一步写进来，移出白名单后也不生效。"""
    with lab.site.session() as db:
        name = "range" if covers else "a"
        safety.trust(db, name, ME, covers)
        safety.ban(db, "a", "x", forever=True)
        safety.distrust(db, name, ME)
        assert not safety.banned(db, "a") and safety.live(db) == []


def test_range_removed_by_the_older_version(lab, safety):
    """退回 0.1.10 后移除一段，旧版只删 safety_trust 的行。再升级上来，段里的不再算白名单，也能重新添加。"""
    with lab.site.session() as db:
        safety.trust(db, "range", ME, ["a", "b"])
        safety.trust(db, "other", ME, ["b"])
        db.execute(delete(store.trust).where(store.trust.c.ip_tag == "range"))
        safety.ban(db, "a", "x", forever=True)
        assert safety.trusts(db, ["a", "b"]) == {"b": ["other"]} and safety.banned(db, "a")
        assert not safety.distrust(db, "range", ME)
        assert safety.trust(db, "range", ME, ["a"]) and safety.trusts(db, ["a", "b"]) == {"a": ["range"], "b": ["other"]} and not safety.banned(db, "a")
        db.execute(delete(store.trust).where(store.trust.c.ip_tag == "range"))
        service.sweep(db, 30)
        assert [tuple(r) for r in db.execute(select(store.trust_cover))] == [("b", "other")]
