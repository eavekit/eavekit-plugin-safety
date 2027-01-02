"""安全防护：加密和指纹、限频和封禁、操作记录。加密在 vault.py，表在 store.py，封禁和记录在 service.py。"""

from collections.abc import Callable, Iterable
from typing import Any

from eavekit import KitError, Migration, Permission, Plugin, Refuse, Setting, Task, i18n
from fastapi import APIRouter, Path, Query, Request
from sqlalchemy import insert, select
from sqlalchemy.exc import IntegrityError

from . import service, store
from .text import T
from .vault import Unreadable, Vault


class Safety(Plugin):
    """key 是主密钥，32 字节的 base64 文字，也可以给一个函数，启动时才去读。只能由站点从服务器上的文件或环境变量里拿，不能存进数据库。
    老站点的密钥不是 base64，就给 bytes，原样用。

    old 是换下来的旧密钥，只用来解开以前的。prefix 混在每把派生的钥匙里，用起来以后不能改。
    allow 是从来不封的地址。actor 把操作的人写成记录里的名字。
    """

    name = "safety"
    title = "安全防护"
    tags = ("安全", "后台")
    protocol = "0.1"
    version = "0.1.13"
    project = "eavekit/eavekit-plugin-safety"
    essential = True
    metadata = store.meta
    migrations = (Migration("append_only", store.append_only, new_site=True),)
    provides = ("vault", "safety")
    permissions = (Permission("safety:read", T("perm.read"), T("plugin.title")), Permission("safety:lift", T("perm.lift"), T("plugin.title")))
    settings = (
        Setting("safety_ban", T("set.ban"), "watch", T("set.ban.help"), choices=("watch", "enforce"), careful=("watch",),
                labels={"watch": T("ban.watch"), "enforce": T("ban.enforce")}),
        Setting("safety_days", T("set.days"), 30, unit=T("unit.days"), least=1, most=365),
    )
    tasks = (Task("清理可疑访问记录和过期封禁", "sweep", 1440, title=T("task.sweep")),)

    def __init__(self, key: str | bytes | Callable[[], str | bytes] = "", *, old: Iterable[str | bytes] = (), prefix: str = "eavekit", allow: Iterable[str] = (),
                 actor: Callable[[Any], str] = lambda user: str(user.id)):
        self.key, self.old, self.prefix, self.allow, self.actor = key, tuple(old), prefix, tuple(allow), actor

    def setup(self, kit):
        super().setup(kit)
        key = self.key() if callable(self.key) else self.key
        try:
            vault = Vault(key, self.old, self.prefix)
        except ValueError as error:
            raise KitError(T("start.key", why=error.args[0])) from None
        self.safety = service.Safety({vault.tag("ip", ip) for ip in self.allow}, lambda: kit.host.setting("safety_ban") == "enforce", self.actor)
        kit.provide("vault", vault)
        kit.provide("safety", self.safety)

    def start(self):
        """第一次启动时封一小段字存着，以后每次试着解开。解不开就不启动，免得新旧两把钥匙混着用。"""
        vault, proof = self.kit.service("vault"), store.proof
        with self.kit.host.session() as db:
            sealed = db.scalar(select(proof.c.sealed).where(proof.c.id == 1))
            try:
                if sealed is not None:
                    vault.open("safety.proof", sealed)
                    return
                with db.begin_nested():
                    db.execute(insert(proof).values(id=1, sealed=vault.seal("safety.proof", "ok")))
                db.commit()
            except Unreadable:
                raise KitError(T("start.other")) from None
            except IntegrityError:  # 另一个进程刚写了
                pass

    def sweep(self, db):
        service.sweep(db, self.kit.host.setting("safety_days"))
        db.commit()

    def routers(self):
        host = self.kit.host
        api = APIRouter(prefix="/safety")

        @api.get("/log")
        def log(before: int | None = Query(None, ge=1, lt=2**63), me=host.user("safety:read"), db=host.db()):
            return i18n.local({"items": self.safety.history(db, before)})

        @api.get("/bans")
        def bans(me=host.user("safety:read"), db=host.db()):
            today = {i18n.local(kind): n for kind, n in self.safety.today(db).items()}
            return i18n.local({"items": self.safety.bans(db), "today": today, "enforce": self.safety.enforce()})

        @api.post("/bans/{ban}/lift")
        def lift(request: Request, ban: str = Path(pattern=r"^\w{1,32}$"), me=host.user("safety:lift"), db=host.db()):
            if "step_up" in host.capabilities:
                host.step_up(db, request, me, T("perm.lift"))
            if not self.safety.lift(db, ban, me):
                raise Refuse(T("no.ban"), 404)
            db.commit()
            return {"ok": True}

        return [api]
