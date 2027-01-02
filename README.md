<img src="docs/banner.svg" width="100%" alt="安全防护：钥匙收好，谁动过都记着">

# 安全防护

简体中文 | [English](README.en.md)

[![版本](https://img.shields.io/badge/%E7%89%88%E6%9C%AC-0.1.13-blue)](https://github.com/eavekit/eavekit-plugin-safety/releases/latest)
[![测试](https://github.com/eavekit/eavekit-plugin-safety/actions/workflows/check.yml/badge.svg?event=pull_request)](https://github.com/eavekit/eavekit-plugin-safety/actions/workflows/check.yml)
[![框架](https://img.shields.io/badge/%E6%A1%86%E6%9E%B6-%E2%89%A5%200.1.33-blue)](https://github.com/eavekit/eavekit/releases)
[![Python](https://img.shields.io/badge/Python-%E2%89%A5%203.12-blue)](https://www.python.org/downloads/)

提供加密、限流、封禁和防篡改的操作日志。

## 做什么

- 由一个主密钥派生每种用途的密钥，加密的内容无法在其他用途中解密。
- 计算无法反查的指纹，邮箱和 IP 无需保存原文也可以查重和限频。
- 限制请求频率；一小时内多次出现可疑行为时封禁，再次封禁的时间更长。默认仅记录，不执行封禁。
- 记录操作日志，只能追加，数据库拒绝修改和删除。
- 界面支持简体中文和英文。

不支持：登录（使用登录插件）、防御流量攻击、按国家封禁。

## 安装和开关

需要协议 0.1、框架 0.1.33，支持 SQLite、PostgreSQL、MySQL 和 MariaDB。

```bash
pip install vendor/*.whl
```

主密钥为 32 字节的 base64 文字，保存在服务器上的文件中。生成后**另外在服务器以外保存一份**，丢失后无法解密：

```bash
mkdir -p keys && (umask 077; python -c 'import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())' > keys/safety)
```

在站点配置文件中填写：

```toml
[secrets]
safety_key = "file:keys/safety"

[plugins.safety]
args = { key = "secret:safety_key" }
```

不使用配置文件时直接传入：

```python
kit = Kit(Site(), [Safety(lambda: Path("keys/safety").read_text()), ...])
```

| 参数 | 说明 |
|---|---|
| `key` | 主密钥。文字按 base64 解码，必须正好为 32 字节；字节原样使用，至少 32 字节。也可以传入函数，启动时才读取。没有提供或长度不正确时无法启动。插件不会自行生成并保存到数据库，否则获得数据库的人可以解密全部内容 |
| `old` | 更换下来的旧主密钥，只用于解密以前的内容 |
| `prefix` | 参与派生每个密钥的文字，默认为 `eavekit`，使用后不能修改 |
| `allow` | 不会被封禁的地址，例如自己的网络 |
| `actor` | 函数，将操作者转换为记录中的名称，默认为编号。多人管理的站点应能区分每个人，不要返回固定的名称 |

安装了插件管理的站点，在后台安装后即可使用。自行接入页面时：

```js
import safety from 'eavekit-safety-web/page.js'
```

将 `safety(host)` 放进 `createKit` 的 `plugins`。单独放置页面时使用 `createPage(host, { says })`，`says` 写成 `{ 动作: 记录 => 一句话 }`，操作日志显示对应的说明，没有提供的动作原样显示。`says` 也可以写在 `safety(host, { says })` 中。

“仅记录，不封禁”的开关可放在设置、侧边栏和首页，位置在站点中调整。站点提供 `host.saveSetting(名字, 值)` 时才显示，是否需要验证身份由站点决定。

停用：确认没有其他插件需要 `vault` 或 `safety`，从清单中移除插件，然后重启。

### 使用已有的密钥

已有其他格式的密钥时，**不要重新生成**，否则无法解密以前的内容。将密钥转换为字节传入，会原样使用。`prefix` 和 `actor` 也需要与以前一致，任何一个填写错误时，以前的密文都无法解密，以前的封禁也无法对应。例如从晴窗迁移时：

```python
Safety(old_key.encode(), prefix="sunpane", actor=lambda user: "owner")
```

上线前，先在从备份恢复的数据库上解密每一处密文。插件启动时会验证一小段内容，但该内容在第一次启动时才保存，第一次就填写错误时无法发现。

## 依赖

没有必须安装的插件。限频使用 SunLatch，安装包在 `vendor/` 中。

- 可选：站点提供 `step_up` 时，解除封禁需要重新验证身份；没有时只检查权限。
- 提供给其他插件：两种能力，写法见框架协议第 8 节。
  - `vault`：`seal`、`open`、`tag`。用途确定后不能改名。无法解密时抛出错误，不返回空值。
  - `safety`：`limiter`、`banned`、`strike`、`ban`、`lift`、`audit`，以及供页面使用的 `bans`、`today`、`history`。都不提交事务，由调用方提交。0.1.9 起新增下列函数，供自行管理封禁和白名单的插件使用，来源都填写指纹：

    | 函数 | 做什么 |
    |---|---|
    | `ban(db, 来源, 原因, user=None, seconds=None, *, forever=False, covers=(), enforced=None)` | 封禁。`seconds` 为时长，`forever` 为永久，都不填写时逐次延长。`enforced` 指定本次执行还是仅记录，不填写时按设置（0.1.11 起）。执行封禁时，以前仅记录的不计入次数，同一来源未到期的仅记录由本次接替。封禁 IP 段时，`covers` 填写段内每个来源的指纹，生效中的段合计最多 262,144 个，超出时抛出 `ValueError` |
    | `change(db, 编号, user, reason=None, seconds=None, forever=False, enforce=False)` | 修改原因和时长，`enforce` 将只记录的封禁改为当前的处理方式 |
    | `find(db, 来源们)` | 返回每个来源最近一次封禁，包括所在 IP 段的封禁。`active` 为是否生效，`times` 为封禁次数，执行封禁时不含仅记录的 |
    | `past(db, 来源们)` | 返回每个来源保留的全部封禁，最早的在前（0.1.11 起） |
    | `get(db, 编号们)`、`live(db, skip=0, most=50, forever=False)` | 按编号查询；列出未解除的封禁 |
    | `trust(db, 来源, user, covers=())`、`distrust(db, 来源, user)` | 加入、移出白名单，返回是否有变化，两者都会同时解除未到期的封禁。加入 IP 段时，`covers` 填写段内每个来源的指纹（0.1.11 起），上限与封禁相同 |
    | `trusted(db, 来源们)` | 返回其中在白名单中的来源，包括参数 `allow` 中的地址 |
    | `trusts(db, 来源们)` | 同上，并返回各由白名单中的哪几条生效（0.1.11 起） |

- `audit(db, user, 做什么, 对象="", 细节="", request=None)` 与框架的 `Host.audit` 写法相同。`user` 为空时记录为 `system`，传入文字时直接作为名称；细节也可以传入字典。原因、可疑行为的种类和细节可以传入 `T()` 的文字，会连同其他语言一起保存，返回时带着（0.1.12 起）。`request` 不读取也不保存，避免记录 IP。
- 限频和封禁的来源使用 `tag("ip", 地址)` 计算。同一用户的 IPv6 地址可能频繁变化，因此按 /64 合并；站点自行合并过的也可以使用，计算结果相同。
- `limiter` 保存在内存中，重启后清零，多个进程分别计数。

## 设置

| 键 | 名称 | 默认 | 说明 |
|---|---|---|---|
| `safety_ban` | 可疑来源处理方式 | `watch` | `watch` 仅记录，`enforce` 执行封禁。建议先仅记录一段时间，确认没有误判。改回仅记录需要验证身份 |
| `safety_days` | 记录保留天数 | 30 | 1 到 365 |

## 权限

| 键 | 能做什么 | 建议给谁 |
|---|---|---|
| `safety:read` | 查看操作日志和封禁 | 管理员 |
| `safety:lift` | 解除封禁 | 管理员 |

## 接口

| 接口 | 谁能调 | 做什么 |
|---|---|---|
| `GET /safety/log` | `safety:read` | 返回操作日志，最新的在前，每次 50 条，`before` 填写最后一条的编号以继续查看 |
| `GET /safety/bans` | `safety:read` | 返回生效中的封禁和最近一天各类可疑行为的次数。来源只返回指纹的前 6 位，`enforce` 表示当前执行封禁还是仅记录 |
| `POST /safety/bans/{ban}/lift` | `safety:lift` | 解除一条封禁 |

## 数据表

前三张表沿用旧站点的名称，因此没有以插件名开头。

| 表 | 存什么 | 有没有个人信息 |
|---|---|---|
| `audit_log` | 沿用旧表。操作者、操作、对象和细节 | 取决于调用方写入的内容，不要写入密码和正文 |
| `security_event` | 沿用旧表。可疑行为，来源为指纹 | 没有原始地址 |
| `ban` | 沿用旧表。封禁的截止时间和原因 | 没有原始地址 |
| `safety_range` | 封禁的 IP 段内每个来源的指纹 | 没有原始地址 |
| `safety_trust` | 白名单，来源为指纹 | 没有原始地址 |
| `safety_trust_range` | 白名单的 IP 段内每个来源的指纹 | 没有原始地址 |
| `safety_proof` | 用主密钥加密的一小段内容，启动时用于核对密钥 | 没有 |

`security_event` 和 `ban` 按 `safety_days` 清理，`safety_range` 随对应的封禁清理。永久封禁保留到解除，解除后再按天数清理。白名单保留到移除为止，操作日志一直保留。

**操作日志的保护范围**：数据库中的触发器会拒绝修改和删除。如果日常使用的数据库账号是表的所有者，它可以先移除触发器，此时只能防止误操作。需要在站点被入侵时仍无法修改日志，应使用两个账号：所有者账号只在升级时使用，运行 `kit.prepare(engine=...)`；日常账号只授予读写数据的权限。在 MySQL 和 MariaDB 上不要授予 `DROP`，否则可以用 `TRUNCATE` 清空整张表，触发器无法阻止。SQLite 只能防止误操作。

## 停用和移除

停用后数据表保留，重新安装后照常使用。不再使用时，先备份，再删除上面七张表。主密钥需要保留到没有其他插件使用为止。

## 升级记录

### 0.1.13

各版本的更新内容、升级方法和能否回退，见 [CHANGELOG.md](CHANGELOG.md)。

## 开发

```bash
pip install vendor/*.whl
pip install --find-links vendor -e '.[dev]'
pytest && (cd web && node --test)
```

使用 PostgreSQL、MySQL 或 MariaDB 测试时，会清空目标数据库，只能指向专用的空库：

```bash
EAVEKIT_TEST_DB=postgresql+psycopg://用户:密码@127.0.0.1/空库 pytest
```

## 许可证

[Apache-2.0](LICENSE)
