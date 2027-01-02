"""永久封禁、封一段 IP、改封禁、按编号查，给安全中心这样的插件用。"""

import time
from types import SimpleNamespace

import pytest
from eavekit import check
from sqlalchemy import func, select, update

from eavekit_safety import service, store

ME, DAY = SimpleNamespace(id=7), 86_400_000


@pytest.fixture
def safety(lab):
    lab.site.stored["safety_ban"] = "enforce"
    return lab.kit.service("safety")


def test_forever_outlives_the_cleaning_until_lifted(lab, safety, monkeypatch):
    with lab.site.session() as db:
        bid = safety.ban(db, "a", "x", ME, forever=True)["id"]
        later = store.now_ms() + 4000 * DAY
        monkeypatch.setattr(service, "now_ms", lambda: later)
        service.sweep(db, 1)
        assert safety.banned(db, "a") and safety.find(db, ["a"])["a"]["forever"] and safety.bans(db)[0]["forever"]
        assert safety.lift(db, bid, ME) and not safety.banned(db, "a")
        service.sweep(db, 30)
        assert not safety.get(db, [bid])[bid]["active"]  # 解除以后还留一段，看得出封过
        monkeypatch.setattr(service, "now_ms", lambda: later + 31 * DAY)
        service.sweep(db, 30)
        assert safety.get(db, [bid]) == {}


def test_range(lab, safety):
    with lab.site.session() as db:
        bid = safety.ban(db, "range", "x", ME, seconds=60, covers=["a", "b", "b", "c"])["id"]
        safety.trust(db, "c", ME)
        assert [safety.banned(db, t) for t in "abcd"] == [True, True, False, False]
        got = safety.find(db, ["a", "d"])
        assert set(got) == {"a"} and (got["a"]["id"], got["a"]["tag"], got["a"]["active"], got["a"]["times"]) == (bid, "range", True, 0)
        for _ in range(5):
            safety.strike(db, "a", "wrong")
        assert len(safety.live(db)) == 1  # 已经在封着的段里，不再另封
        safety.lift(db, bid, ME)
        assert not safety.banned(db, "a") and not safety.find(db, ["a"])["a"]["active"] and safety.covered(db) == 0


def test_range_is_cleaned_with_its_ban(lab, safety):
    with lab.site.session() as db:
        safety.ban(db, "one", "x", covers=["a"], seconds=60)
        safety.ban(db, "two", "x", covers=["a", "b"], forever=True)
        db.execute(update(store.ban).where(store.ban.c.ip_tag == "one").values(until=1))
        service.sweep(db, 1)
        assert db.scalar(select(func.count()).select_from(store.cover)) == 2 and safety.banned(db, "a")


def test_too_many_in_ranges(lab, safety, monkeypatch):
    monkeypatch.setattr(service, "MOST_COVERED", 3)
    with lab.site.session() as db:
        safety.ban(db, "r", "x", covers=["a", "b"])
        with pytest.raises(ValueError):
            safety.ban(db, "s", "x", covers=["c", "d"])
        assert len(safety.live(db)) == 1


def test_change(lab, safety):
    with lab.site.session() as db:
        bid = safety.ban(db, "a", "x")["id"]
        assert safety.change(db, bid, ME, reason="y", forever=True) and safety.live(db, forever=True)[0]["reason"] == "y"
        assert safety.change(db, bid, ME, seconds=60) and safety.live(db, forever=True) == []
        assert safety.live(db)[0]["reason"] == "y" and not safety.change(db, bid, ME)
        safety.lift(db, bid, ME)
        assert not safety.change(db, bid, ME, reason="z") and not safety.change(db, "none", ME, reason="z")
        assert [r["action"] for r in safety.history(db)] == ["ban.lift", "ban.change", "ban.change", "ban.add"]


def test_watched_ban_can_be_put_in_force(lab, safety):
    lab.site.stored["safety_ban"] = "watch"
    with lab.site.session() as db:
        bid = safety.ban(db, "a", "x", forever=True)["id"]
        lab.site.stored["safety_ban"] = "enforce"
        assert not safety.live(db)[0]["active"] and not safety.banned(db, "a")
        assert safety.change(db, bid, ME, enforce=True) and safety.banned(db, "a")


def test_times_and_pages(lab, safety):
    with lab.site.session() as db:
        for tag in "aab":
            safety.ban(db, tag, "x")
        safety.lift(db, safety.ban(db, "a", "x")["id"], ME)
        assert {k: v["times"] for k, v in safety.find(db, ["a", "b"]).items()} == {"a": 2, "b": 1}
        first, second = safety.live(db, most=2), safety.live(db, skip=2, most=2)
        assert len({b["id"] for b in first + second}) == 3


def test_do_not_commit(lab, safety):
    with lab.site.session() as db, check.no_commit(db):
        bid = safety.ban(db, "r", "x", covers=["a"], forever=True)["id"]
        safety.change(db, bid, ME, seconds=60)
        safety.lift(db, bid, ME)


def test_say_whether_to_enforce(lab, safety):
    with lab.site.session() as db:
        safety.ban(db, "a", "x", seconds=60, enforced=False)
        assert not safety.banned(db, "a") and not safety.find(db, ["a"])["a"]["active"] and not safety.live(db)[0]["enforced"]
        lab.site.stored["safety_ban"] = "watch"
        safety.ban(db, "b", "x", seconds=60, enforced=True)
        assert safety.banned(db, "b") and safety.find(db, ["b"])["b"]["active"]


def test_watched_ones_do_not_make_it_longer(lab, safety):
    with lab.site.session() as db:
        for _ in range(3):
            safety.ban(db, "a", "x", enforced=False)
        assert safety.find(db, ["a"])["a"]["times"] == 0 and len(safety.live(db)) == 3
        got = safety.ban(db, "a", "x")
        assert abs(got["until"] - store.now_ms() - DAY / 24) < 60_000
        assert [b["id"] for b in safety.live(db)] == [got["id"]]  # 只记录的由真的接着，不再单独列
        assert [b["enforced"] for b in safety.past(db, ["a"])["a"]] == [False] * 3 + [True]


def strikes(safety, db, number):
    """一次次记，返回每次以后是不是封着。"""
    out = []
    for _ in range(number):
        safety.strike(db, "a", "wrong", limit=5)
        out.append(safety.banned(db, "a"))
        time.sleep(0.002)
    return out


def test_watched_by_others_does_not_restart_the_count(lab, safety):
    with lab.site.session() as db:
        strikes(safety, db, 4)
        safety.ban(db, "a", "别的插件", seconds=60, enforced=False)
        time.sleep(0.002)
        assert strikes(safety, db, 1) == [True]


def test_turning_on_does_not_look_back(lab, safety):
    """只记录时已经判定过的那几次，改成真封以后不再算，要重新够次数才封。"""
    lab.site.stored["safety_ban"] = "watch"
    with lab.site.session() as db:
        strikes(safety, db, 5)
        assert len(safety.live(db)) == 1
        lab.site.stored["safety_ban"] = "enforce"
        assert strikes(safety, db, 5) == [False] * 4 + [True]
