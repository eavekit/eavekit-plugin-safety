"""安全防护插件：记几条短便签。声明和接线放这里，表在 store.py，做事的函数在 service.py。"""

from eavekit import Permission, Plugin, Setting, Task
from fastapi import APIRouter, Body

from . import service, store


class Safety(Plugin):
    name = "safety"
    title = "安全防护"
    protocol = "0.1"
    version = "0.1.0"
    metadata = store.meta
    permissions = (Permission("safety:edit", "写安全防护", "安全防护"),)
    settings = (Setting("safety_max", "最多几条", 100, "到了就不能再写"),)
    tasks = (Task("清理空的安全防护", "trim", minutes=60),)

    def trim(self, db):
        service.trim(db)
        db.commit()

    def routers(self):
        host = self.kit.host
        api = APIRouter(prefix="/safety")

        @api.get("")
        def some(me=host.user(), db=host.db()):
            return {"rows": service.rows(db)}

        @api.post("")
        def add(text: str = Body(embed=True, min_length=1, max_length=store.LONGEST), me=host.user("safety:edit"), db=host.db()):
            new = service.add(db, me.id, text, host.setting("safety_max"))
            db.commit()
            return {"id": new}

        return [api]
