"""限频、封禁、操作记录：不认识 HTTP，也不提交，由调用的一方提交。"""

from collections.abc import Callable, Mapping
from typing import Any

from sqlalchemy import delete, func, insert, select, update
from sunlatch.limits import RateLimiter, ban_seconds

from .store import ban, event, log, new_id, now_ms

HOUR, DAY = 3_600_000, 86_400_000


class Safety:
    def __init__(self, allow: set[str], enforce: Callable[[], bool], actor: Callable[[Any], str]):
        self.allow, self.enforce, self.actor = allow, enforce, actor

    def audit(self, db, user: Any, action: str, target: str = "", detail: str | Mapping[str, Any] = "", request: Any = None) -> None:
        """和框架的 Host.audit 一样的写法。user 不写是系统自己做的，写文字就直接当名字。request 只为写法一致，不看也不存，免得记下 IP。"""
        who = "system" if user is None else user if isinstance(user, str) else self.actor(user)
        target = target.replace("\0", "")[:300]  # 记不下不能连累正在做的事
        more = dict(detail) if isinstance(detail, Mapping) else {"text": detail} if detail else {}
        db.execute(insert(log).values(actor=who, action=action, target=target, detail=more))

    def limiter(self, limit: int, seconds: float) -> RateLimiter:
        """记在内存里，重启就清零。每个进程各记各的。"""
        return RateLimiter(limit, seconds)

    def banned(self, db, tag: str) -> bool:
        return tag not in self.allow and db.scalar(select(ban.c.id).where(ban.c.ip_tag == tag, ban.c.enforced, ~ban.c.lifted, ban.c.until > now_ms()).limit(1)) is not None

    def strike(self, db, tag: str, kind: str, limit: int = 3) -> None:
        """记一次可疑行为，一小时内到 limit 次就判定要封。"""
        if db.get_bind().dialect.name == "postgresql":  # 同一来源同时来好几个请求时，只封一次。SQLite 写的时候本来就排队
            db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"strike {tag}", 0))))
        now = now_ms()
        db.execute(insert(event).values(at=now, kind=kind, ip_tag=tag))
        if tag in self.allow:
            return
        last = db.scalar(select(func.max(ban.c.created)).where(ban.c.ip_tag == tag)) or 0
        recent = db.scalar(select(func.count()).select_from(event).where(event.c.ip_tag == tag, event.c.at > max(now - HOUR, last)))
        real = [ban.c.enforced] if self.enforce() else []  # 开着真封时，以前只记录的那次不算封着
        active = db.scalar(select(ban.c.id).where(ban.c.ip_tag == tag, ~ban.c.lifted, ban.c.until > now, *real).limit(1))
        if recent >= limit and not active:
            self.ban(db, tag, kind)

    def ban(self, db, tag: str, reason: str, user: Any = None) -> dict:
        """user 是谁封的，不写就是自动封的。同一个来源被封过几次，这次就封得更久。"""
        now, new = now_ms(), new_id()
        before = db.scalar(select(func.count()).select_from(ban).where(ban.c.ip_tag == tag, ~ban.c.lifted))
        row = {"until": now + ban_seconds(before) * 1000, "enforced": self.enforce()}
        db.execute(insert(ban).values(id=new, ip_tag=tag, reason=reason[:100], created=now, **row))
        self.audit(db, user, "ban.add", new, {"reason": reason, "enforced": row["enforced"]})
        return {"id": new, **row}

    def lift(self, db, bid: str, user: Any) -> bool:
        done = db.execute(update(ban).where(ban.c.id == bid, ~ban.c.lifted).values(lifted=True)).rowcount > 0
        if done:
            self.audit(db, user, "ban.lift", bid)
        return done

    def today(self, db) -> dict[str, int]:
        """最近一天各种可疑行为的次数。"""
        rows = db.execute(select(event.c.kind, func.count()).where(event.c.at > now_ms() - DAY).group_by(event.c.kind))
        return {kind: number for kind, number in rows}

    def bans(self, db) -> list[dict]:
        rows = db.execute(select(ban).where(~ban.c.lifted, ban.c.until > now_ms()).order_by(ban.c.created.desc()).limit(100))
        return [{"id": b.id, "who": b.ip_tag[:6], "reason": b.reason, "until": b.until, "enforced": b.enforced} for b in rows]

    def history(self, db, before: int | None = None) -> list[dict]:
        query = select(log).order_by(log.c.id.desc()).limit(50)
        return [dict(r) for r in db.execute(query.where(log.c.id < before) if before else query).mappings()]


def sweep(db, days: int) -> None:
    """操作记录不清，数据库也不许删。"""
    old = now_ms() - days * DAY
    db.execute(delete(event).where(event.c.at < old))
    db.execute(delete(ban).where(ban.c.until < old))
