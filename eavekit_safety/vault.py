"""由一个主密钥派生各种用途的钥匙，互不通用。"""

import base64
import binascii
import hashlib
import hmac
import logging
from collections.abc import Iterable

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from sunlatch.limits import source_key

log = logging.getLogger("eavekit.safety")


class Unreadable(ValueError):
    """密文解不开：换过主密钥，或者被改过。"""


def read_key(key: str | bytes) -> bytes:
    """文字是 32 字节的 base64，两种字母表都认；老站点的密钥不是这种写法，就直接给字节，原样用。"""
    if isinstance(key, bytes):
        if len(key) < 32:
            raise ValueError("主密钥过短，至少 32 字节")  # i18n: 启动时的报错
        return key
    try:
        raw = base64.b64decode(key.strip().replace("-", "+").replace("_", "/"), validate=True)
    except (binascii.Error, ValueError):  # 原来的报错会带着内容，不接着往外抛
        raw = b""
    if len(raw) != 32:
        raise ValueError("主密钥格式错误，应为 32 字节的 base64 文字，共 44 个字符")  # i18n: 启动时的报错
    return raw


class Vault:
    def __init__(self, key: str | bytes, old: Iterable[str | bytes] = (), prefix: str = "eavekit"):
        self._keys, self._prefix = [read_key(k) for k in (key, *old)], prefix

    def _derive(self, key: bytes, use: str) -> bytes:
        return hmac.new(key, f"{self._prefix}/{use}".encode(), hashlib.sha256).digest()

    def _box(self, use: str) -> MultiFernet:
        """用第一把封，每一把都试着解。"""
        return MultiFernet([Fernet(base64.urlsafe_b64encode(self._derive(k, f"seal/{use}"))) for k in self._keys])

    def tag(self, use: str, value: str) -> str:
        """不能反查的指纹：没有密钥就没法拿常见邮箱或 IP 一个个试。

        用途是 ip 时，IPv6 按 /64 合成一个来源。站点已经合好的，算出来不变。
        """
        value = source_key(value) if use == "ip" else value
        return hmac.new(self._derive(self._keys[0], use), value.encode(), hashlib.sha256).hexdigest()[:32]

    def seal(self, use: str, text: str) -> str:
        """每种用途一把钥匙，这里封的拿到别处打不开。用途定了就不能改名。"""
        return self._box(use).encrypt(text.encode()).decode() if text else ""

    def open(self, use: str, sealed: str) -> str:
        """没存东西就是空的。存了却解不开就抛 Unreadable，不能当成空的接着用。"""
        if not sealed:
            return ""
        try:
            return self._box(use).decrypt(sealed.encode()).decode()
        except InvalidToken:
            log.warning("无法解密 %s 的内容，请检查主密钥是否已更换", use)
            raise Unreadable(use) from None
