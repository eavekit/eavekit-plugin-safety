"""七张表。前三张的名字是从老站点沿用的，所以不以插件名开头。"""

import time
import uuid

from eavekit import sql
from sqlalchemy import JSON, BigInteger, Boolean, Column, Identity, Integer, MetaData, String, Table, Text, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import DBAPIError


def now_ms() -> int:
    return int(time.time() * 1000)


def new_id() -> str:
    return uuid.uuid4().hex


meta = MetaData()
number = BigInteger().with_variant(Integer, "sqlite")  # SQLite 只有 INTEGER 的主键会自己编号
log = Table(
    "audit_log", meta,
    Column("id", number, Identity(), primary_key=True), Column("at", BigInteger, nullable=False, default=now_ms),
    Column("actor", String(40), nullable=False), Column("action", String(60), nullable=False), Column("target", String(300), nullable=False),
    Column("detail", JSON().with_variant(JSONB, "postgresql"), nullable=False),
)
event = Table(
    "security_event", meta,
    Column("id", String(32), primary_key=True, default=new_id), Column("at", BigInteger, nullable=False, index=True),
    Column("kind", String(40), nullable=False), Column("said", Text),  # 其他语言的写法，见 text.py
    Column("ip_tag", String(32), nullable=False, index=True),
)
# enforced 为假，表示判定该封，但那时开着“只记录”
ban = Table(
    "ban", meta,
    Column("id", String(32), primary_key=True, default=new_id), Column("ip_tag", String(32), nullable=False, index=True), Column("reason", String(100), nullable=False),
    Column("enforced", Boolean, nullable=False), Column("created", BigInteger, nullable=False), Column("until", BigInteger, nullable=False),
    Column("lifted", Boolean, nullable=False, default=False), Column("said", Text),  # reason 的其他语言
)
# 封一段 IP 时，里面每个来源的指纹各一行，ban 里还是只有一条。这样站点照旧拿一个指纹来问就行
cover = Table(
    "safety_range", meta,
    Column("ip_tag", String(32), primary_key=True), Column("ban", String(32), primary_key=True, index=True),
)
# 白名单：这些来源不封，记可疑行为时也不判定要封。加进来和移除由用 safety 的插件做
trust = Table("safety_trust", meta, Column("ip_tag", String(32), primary_key=True), Column("created", BigInteger, nullable=False))
# 白名单里的一段 IP，里面每个来源的指纹各一行，safety_trust 里还是只有一条
trust_cover = Table(
    "safety_trust_range", meta,
    Column("ip_tag", String(32), primary_key=True), Column("trust", String(32), primary_key=True, index=True),
)
# 用主密钥封的一小段字，启动时试着解开，换错了密钥或 prefix 马上就知道
proof = Table("safety_proof", meta, Column("id", Integer, primary_key=True), Column("sealed", String(300), nullable=False))


def append_only(db) -> None:
    """操作记录只能追加，修改和删除由数据库拒绝。老站点已经建过的，照样能再跑一遍。"""
    if db.get_bind().dialect.name == "postgresql":
        steps = (
            "CREATE OR REPLACE FUNCTION audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'audit_log is append-only'; END $$",
            "DROP TRIGGER IF EXISTS audit_append_only ON audit_log",
            "CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log FOR EACH STATEMENT EXECUTE FUNCTION audit_append_only()",
        )
    elif sql.is_mysql(db):
        stop = "FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_log is append-only'"
        steps = tuple(x for what in ("update", "delete") for x in (f"DROP TRIGGER IF EXISTS audit_no_{what}", f"CREATE TRIGGER audit_no_{what} BEFORE {what} ON audit_log {stop}"))
    else:
        stop = "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END"
        steps = tuple(f"CREATE TRIGGER IF NOT EXISTS audit_no_{what} BEFORE {what} ON audit_log {stop}" for what in ("update", "delete"))
    try:
        for step in steps:
            db.execute(text(step))
    except DBAPIError as e:
        if sql.is_mysql(db) and e.orig and e.orig.args[:1] == (1419,):  # MySQL 记着二进制日志时，普通账号不能建触发器
            why = "数据库账号没有创建触发器的权限，无法防止操作日志被修改。请用管理员账号执行这次升级，或者先在 MySQL 里打开 log_bin_trust_function_creators"  # i18n: 启动时的报错
            raise RuntimeError(why) from e
        raise
