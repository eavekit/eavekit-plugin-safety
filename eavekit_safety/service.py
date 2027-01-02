"""限频、封禁、操作记录：不认识 HTTP，也不提交，由调用的一方提交。"""

from collections.abc import Callable, Collection, Mapping
from itertools import batched
from typing import Any

from eavekit import sql
from eavekit.i18n import again, told
from sqlalchemy import case, delete, func, insert, select, union_all, update
from sunlatch.limits import RateLimiter, ban_seconds

from .store import ban, cover, event, log, new_id, now_ms, trust, trust_cover
from .text import T

HOUR, DAY = 3_600_000, 86_400_000
FOREVER = 253_402_214_400_000  # 永久封禁的到期时间写成 9999-12-31，旧版本也认得，清理时也不会删
MOST_COVERED = 262_144  # 还封着的 IP 段里最多一共这么多个来源，白名单里的段也是，免得把数据库撑大


def _row(b: Any, real: bool, now: int) -> dict:
    return {"id": b.id, "tag": b.ip_tag, "reason": again(b.reason, b.said), "created": b.created, "until": b.until, "forever": b.until >= FOREVER, "enforced": b.enforced,
            "lifted": b.lifted, "active": not b.lifted and b.until > now and (b.enforced or not real)}


class Safety:
    def __init__(self, allow: set[str], enforce: Callable[[], bool], actor: Callable[[Any], str]):
        self.allow, self.enforce, self.actor = allow, enforce, actor

    def audit(self, db, user: Any, action: str, target: str = "", detail: str | Mapping[str, Any] = "", request: Any = None) -> None:
        """和框架的 Host.audit 一样的写法。user 不写是系统自己做的，写文字就直接当名字。request 只为写法一致，不看也不存，免得记下 IP。
        action、target 和 detail 里的文字可以是 T()，会连其他语言一起存。"""
        who = "system" if user is None else user if isinstance(user, str) else self.actor(user)
        names = {"/action": action, "/target": target}  # 前面有斜杠，不会和 detail 里的重名
        target = target.replace("\0", "")[:300]  # 记不下不能连累正在做的事
        more = dict(detail) if isinstance(detail, Mapping) else {"text": detail} if detail else {}
        if said := {k: words for k, v in (more | names).items() if (words := told(v))}:  # 其他语言的写法，history 里接回去
            more = {k: str(v) if k in said else v for k, v in more.items()} | {"_said": said}
        db.execute(insert(log).values(actor=who, action=str(action), target=target, detail=more))

    def limiter(self, limit: int, seconds: float) -> RateLimiter:
        """记在内存里，重启就清零。每个进程各记各的。"""
        return RateLimiter(limit, seconds)

    def banned(self, db, tag: str) -> bool:
        ranges = select(trust.c.ip_tag).join(trust_cover, trust_cover.c.trust == trust.c.ip_tag).where(trust_cover.c.ip_tag == tag)
        trusted = select(trust.c.ip_tag).where(trust.c.ip_tag == tag).exists() | ranges.exists()
        live = (ban.c.enforced, ~ban.c.lifted, ban.c.until > now_ms(), ~trusted)
        one, some = select(ban.c.id).where(ban.c.ip_tag == tag, *live), select(ban.c.id).join(cover, cover.c.ban == ban.c.id).where(cover.c.ip_tag == tag, *live)
        return tag not in self.allow and db.execute(union_all(one, some)).first() is not None

    def strike(self, db, tag: str, kind: str, limit: int = 3) -> None:
        """记一次可疑行为，一小时内到 limit 次就判定要封。kind 可以是 T()，会连其他语言一起存。"""
        sql.lock(db, f"strike {tag}")  # 同一来源同时来好几个请求时，只封一次。SQLite 写的时候本来就排队
        now = now_ms()
        db.execute(insert(event).values(at=now, kind=str(kind), said=told(kind), ip_tag=tag))
        if self.trusted(db, [tag]):
            return
        # 上次判定以后的才算。开着真封时，别的插件只记录的那些不算判定过；这里自己判定的（原因就是行为的种类）当时只记录也算，改成真封时不翻旧账
        own = ban.c.reason.in_(select(event.c.kind).where(event.c.ip_tag == tag))
        last = db.scalar(select(func.max(ban.c.created)).where(ban.c.ip_tag == tag, *([ban.c.enforced | own] if self.enforce() else []))) or 0
        recent = db.scalar(select(func.count()).select_from(event).where(event.c.ip_tag == tag, event.c.at > max(now - HOUR, last)))
        if recent >= limit and not self.find(db, [tag]).get(tag, {}).get("active"):  # 开着真封时，以前只记录的那次不算封着
            self.ban(db, tag, kind)

    def ban(self, db, tag: str, reason: str, user: Any = None, seconds: int | None = None, *, forever: bool = False, covers: Collection[str] = (),
            enforced: bool | None = None) -> dict:
        """user 是谁封的，不写就是自动封的。同一个来源被封过几次，这次就封得更久；写了 seconds 就封这么多秒，forever 是永久。

        封一段 IP 时，covers 写里面每个来源的指纹，tag 写这一段自己的指纹。enforced 是真封还是只记录，不写就照设置。
        真封的时候，以前只记录的不算封过；同一个来源还没到期的只记录，到这时为止，由这一条接着。"""
        now, new, real = now_ms(), new_id(), self.enforce() if enforced is None else enforced
        mine = (ban.c.ip_tag == tag, ~ban.c.lifted)
        before = db.scalar(select(func.count()).select_from(ban).where(*mine, *([ban.c.enforced] if real else []))) if seconds is None and not forever else 0
        row = {"until": FOREVER if forever else now + (ban_seconds(before) if seconds is None else seconds) * 1000, "enforced": real}
        covers = set(covers)
        if covers:
            sql.lock(db, "safety range")
            if len(covers) + self.covered(db) > MOST_COVERED:
                raise ValueError(T("much.ban"))
        if real:
            db.execute(update(ban).where(*mine, ~ban.c.enforced, ban.c.until > now).values(until=now))
        db.execute(insert(ban).values(id=new, ip_tag=tag, reason=str(reason)[:100], said=told(reason), created=now, **row))
        for some in batched(sorted(covers), 5000):
            db.execute(insert(cover), [{"ip_tag": t, "ban": new} for t in some])
        more = ({"forever": True} if forever else {}) | ({"size": len(covers)} if covers else {})
        self.audit(db, user, "ban.add", new, {"reason": reason, "enforced": row["enforced"], **more})
        return {"id": new, "forever": forever, **row}

    def covered(self, db) -> int:
        """还封着的 IP 段里一共有几个来源。"""
        return db.scalar(select(func.count()).select_from(cover).join(ban, cover.c.ban == ban.c.id).where(~ban.c.lifted, ban.c.until > now_ms()))

    def change(self, db, bid: str, user: Any, *, reason: str | None = None, seconds: int | None = None, forever: bool = False, enforce: bool = False) -> bool:
        """改一条还没解除、没到期的封禁，不写的不动。seconds 从现在算起。enforce 是把只记录的那条改成按现在的处理方式来。改不到返回假。"""
        now, new = now_ms(), dict[str, Any]()
        if reason is not None:
            new |= {"reason": str(reason)[:100], "said": told(reason)}
        if forever or seconds is not None:
            new["until"] = FOREVER if forever else now + seconds * 1000
        if enforce:
            new["enforced"] = self.enforce()
        done = bool(new) and db.execute(update(ban).where(ban.c.id == bid, ~ban.c.lifted, ban.c.until > now).values(**new)).rowcount > 0
        if done:
            more = {k: v for k, v in new.items() if k != "said"} | ({} if reason is None else {"reason": reason})
            self.audit(db, user, "ban.change", bid, more | ({"forever": True} if forever else {}))
        return done

    def lift(self, db, bid: str, user: Any) -> bool:
        done = db.execute(update(ban).where(ban.c.id == bid, ~ban.c.lifted).values(lifted=True, until=self._cut())).rowcount > 0
        if done:
            self.audit(db, user, "ban.lift", bid)
        return done

    @staticmethod
    def _cut() -> Any:
        """解除时把到期时间提前到现在：永久的解除以后，也要能按保留天数清掉。"""
        return case((ban.c.until > (now := now_ms()), now), else_=ban.c.until)

    def past(self, db, tags: Collection[str]) -> dict[str, list[dict]]:
        """这些来源留着的每一次封禁，早的在前，没封过的不在里面。封过的 IP 段里有它也算，这时 tag 是那一段的。"""
        now, real, out = now_ms(), self.enforce(), {}
        for some in batched(sorted(set(tags)), 500):
            rows = [(b.ip_tag, b) for b in db.execute(select(ban).where(ban.c.ip_tag.in_(some)))]
            rows += [(b.who, b) for b in db.execute(select(cover.c.ip_tag.label("who"), ban).join(ban, cover.c.ban == ban.c.id).where(cover.c.ip_tag.in_(some)))]
            for who, b in sorted(rows, key=lambda x: (x[1].created, x[1].id)):
                out.setdefault(who, []).append(_row(b, real, now))
        return out

    def find(self, db, tags: Collection[str]) -> dict[str, dict]:
        """这些来源最近一次封禁，没封过的不在里面。active 是还封着；开着真封时，只记录的那次不算，和 strike 一样。解除过的也给，created 能看出上次是什么时候判定的。

        封着的 IP 段里有它也算，这时 tag 是那一段的。times 是它自己被封过几次，解除的不算，开着真封时只记录的也不算。"""
        out, real = {}, self.enforce()
        for who, rows in self.past(db, tags).items():
            live = [b for b in rows if b["active"]]  # 有还封着的就给它，免得后面一次已经解除，看成没封
            out[who] = (live or rows)[-1] | {"times": sum(b["tag"] == who and not b["lifted"] and (b["enforced"] or not real) for b in rows)}
        return out

    def get(self, db, ids: Collection[str]) -> dict[str, dict]:
        """按编号找封禁，解除、到期了还没清掉的也给。"""
        now, real, out = now_ms(), self.enforce(), {}
        for some in batched(sorted(set(ids)), 500):
            out |= {b.id: _row(b, real, now) for b in db.execute(select(ban).where(ban.c.id.in_(some)))}
        return out

    def live(self, db, skip: int = 0, most: int = 50, forever: bool = False) -> list[dict]:
        """没解除也没到期的，新的在前。开着真封时，以前只记录的也在里面，active 是假。"""
        query = select(ban).where(~ban.c.lifted, ban.c.until > now_ms(), *([ban.c.until >= FOREVER] if forever else [])).order_by(ban.c.created.desc(), ban.c.id)
        now, real = now_ms(), self.enforce()
        return [_row(b, real, now) for b in db.execute(query.limit(most).offset(skip or None))]

    def trusts(self, db, tags: Collection[str]) -> dict[str, list[str]]:
        """这些来源里从来不封的，各由白名单里的哪几条管着：它自己，或者它所在的段。创建插件时写进 allow 的给空的。"""
        tags, out = set(tags), dict[str, list[str]]()
        for some in batched(sorted(tags), 500):
            for t in db.scalars(select(trust.c.ip_tag).where(trust.c.ip_tag.in_(some))):
                out.setdefault(t, []).append(t)
            # 那一条还在白名单里才算：退回旧版时移除的段，段里的指纹会留下来，由 sweep 清掉
            for r in db.execute(select(trust_cover).join(trust, trust.c.ip_tag == trust_cover.c.trust).where(trust_cover.c.ip_tag.in_(some))):
                out.setdefault(r.ip_tag, []).append(r.trust)
        return {t: [] for t in tags & self.allow} | out

    def trusted(self, db, tags: Collection[str]) -> set[str]:
        """这些来源里，哪些从来不封：创建插件时写进 allow 的，和白名单里的。"""
        return set(self.trusts(db, tags))

    def trust(self, db, tag: str, user: Any, covers: Collection[str] = ()) -> bool:
        """加进白名单，还封着的一起解除，免得移出白名单后又生效。已经在里面的返回假。

        加一段 IP 时，covers 写里面每个来源的指纹，tag 写这一段自己的指纹。"""
        sql.lock(db, f"strike {tag}")  # 正好也在判定要封它时，等那边做完再解除
        if not sql.add(db, trust, {"ip_tag": tag, "created": now_ms()}):
            return False
        db.execute(delete(trust_cover).where(trust_cover.c.trust == tag))  # 退回旧版时移除过的，可能有留下来的
        if covers := set(covers):
            sql.lock(db, "safety range")
            if len(covers) + db.scalar(select(func.count()).select_from(trust_cover)) > MOST_COVERED:
                raise ValueError(T("much.trust"))
            for some in batched(sorted(covers), 5000):
                db.execute(insert(trust_cover), [{"ip_tag": t, "trust": tag} for t in some])
        self._free(db, tag)
        self.audit(db, user, "trust.add", tag[:6], {"size": len(covers)} if covers else {})
        return True

    def distrust(self, db, tag: str, user: Any) -> bool:
        """移出白名单，在里面时判定要封的不算数。不在里面的返回假。"""
        sql.lock(db, f"strike {tag}")
        if not db.execute(delete(trust).where(trust.c.ip_tag == tag)).rowcount:
            return False
        self._free(db, tag)
        db.execute(delete(trust_cover).where(trust_cover.c.trust == tag))
        self.audit(db, user, "trust.remove", tag[:6])
        return True

    def _free(self, db, tag: str) -> None:
        """解除白名单里这一条管着的来源还没到期的封禁。"""
        own = (ban.c.ip_tag == tag) | ban.c.ip_tag.in_(select(trust_cover.c.ip_tag).where(trust_cover.c.trust == tag))
        db.execute(update(ban).where(own, ~ban.c.lifted, ban.c.until > now_ms()).values(lifted=True, until=self._cut()))

    def today(self, db) -> dict[str, int]:
        """最近一天各种可疑行为的次数。"""
        rows = db.execute(select(event.c.kind, func.count(), func.max(event.c.said)).where(event.c.at > now_ms() - DAY).group_by(event.c.kind))
        return {again(kind, said): number for kind, number, said in rows}

    def bans(self, db) -> list[dict]:
        rows = db.execute(select(ban).where(~ban.c.lifted, ban.c.until > now_ms()).order_by(ban.c.created.desc()).limit(100))
        return [{"id": b.id, "who": b.ip_tag[:6], "reason": again(b.reason, b.said), "until": b.until, "enforced": b.enforced, "forever": b.until >= FOREVER} for b in rows]

    def history(self, db, before: int | None = None) -> list[dict]:
        query = select(log).order_by(log.c.id.desc()).limit(50)
        return [self._words(dict(r)) for r in db.execute(query.where(log.c.id < before) if before else query).mappings()]

    @staticmethod
    def _words(row: dict) -> dict:
        """把 audit 另存的其他语言接回去。"""
        detail = row["detail"]
        if not isinstance(detail, dict) or not isinstance(said := detail.get("_said"), dict):
            return row
        names = {k: again(row[k], said.get(f"/{k}")) for k in ("action", "target")}
        return row | names | {"detail": {k: again(v, said.get(k)) for k, v in detail.items() if k != "_said"}}


def sweep(db, days: int) -> None:
    """操作记录不清，数据库也不许删。"""
    old = now_ms() - days * DAY
    db.execute(delete(event).where(event.c.at < old))
    db.execute(delete(ban).where(ban.c.until < old))
    db.execute(delete(cover).where(cover.c.ban.not_in(select(ban.c.id))))
    db.execute(delete(trust_cover).where(trust_cover.c.trust.not_in(select(trust.c.ip_tag))))
