"""安全防护：加密和指纹、限频和封禁、操作记录。加密在 vault.py，表在 store.py，封禁和记录在 service.py。"""

from collections.abc import Callable, Iterable
from typing import Any

from eavekit import KitError, Migration, Permission, Plugin, Refuse, Setting, Task
from fastapi import APIRouter, Path, Query, Request
from sqlalchemy import insert, select
from sqlalchemy.exc import IntegrityError
from sunlatch.limits import source_key

from . import service, store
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
    version = "0.1.6"
    project = "eavekit/eavekit-plugin-safety"
    essential = True
    metadata = store.meta
    migrations = (Migration("append_only", store.append_only, new_site=True),)
    provides = ("vault", "safety")
    permissions = (Permission("safety:read", "看操作记录和封禁", "安全防护"), Permission("safety:lift", "解除封禁", "安全防护"))
    settings = (
        Setting("safety_ban", "可疑的来源怎么办", "watch", "watch 只记录，enforce 真的封。先只记录一阵，看看有没有误伤", choices=("watch", "enforce"), careful=("watch",)),
        Setting("safety_days", "可疑行为和到期的封禁留几天", 30, unit="天", least=1, most=365),
    )
    tasks = (Task("清理可疑行为和旧的封禁", "sweep", 1440),)

    def __init__(self, key: str | bytes | Callable[[], str | bytes] = "", *, old: Iterable[str | bytes] = (), prefix: str = "eavekit", allow: Iterable[str] = (),
                 actor: Callable[[Any], str] = lambda user: str(user.id)):
        self.key, self.old, self.prefix, self.allow, self.actor = key, tuple(old), prefix, tuple(allow), actor

    def setup(self, kit):
        super().setup(kit)
        key = self.key() if callable(self.key) else self.key
        try:
            vault = Vault(key, self.old, self.prefix)
        except ValueError as error:
            raise KitError(f"安全防护：{error}。生成的办法在说明的「安装和开关」里") from None
        self.safety = service.Safety({vault.tag("ip", source_key(ip)) for ip in self.allow}, lambda: kit.host.setting("safety_ban") == "enforce", self.actor)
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
                raise KitError("安全防护：主密钥或 prefix 和以前用的不一样，解不开以前存的东西。换回原来的；是有意换的，就把旧密钥写进 old") from None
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
            return {"items": self.safety.history(db, before)}

        @api.get("/bans")
        def bans(me=host.user("safety:read"), db=host.db()):
            return {"items": self.safety.bans(db), "today": self.safety.today(db), "enforce": self.safety.enforce()}

        @api.post("/bans/{ban}/lift")
        def lift(request: Request, ban: str = Path(pattern=r"^\w{1,32}$"), me=host.user("safety:lift"), db=host.db()):
            if "step_up" in host.capabilities:
                host.step_up(db, request, me, "解除封禁")
            if not self.safety.lift(db, ban, me):
                raise Refuse("没找到这条封禁", 404)
            db.commit()
            return {"ok": True}

        return [api]
