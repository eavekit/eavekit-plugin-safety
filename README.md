<img src="docs/banner.svg" width="100%" alt="安全防护：钥匙收好，谁动过都记着">

# 安全防护

给别的插件用的底子：加密、限频、封禁，和一份改不了的操作记录。

## 做什么

- 一把主密钥派生出每种用途的钥匙，这里封的拿到别处打不开
- 做不能反查的指纹，邮箱和 IP 不用存原文也能查重、限频
- 限频；一小时内可疑几次就封，封过的下次更久。默认只记录，不真的封
- 记下谁做了什么。只能追加，数据库会拒绝修改和删除

不做的：登录（用登录插件）、拦流量攻击、按国家封。

## 安装和开关

```bash
pip install vendor/*.whl
```

主密钥是 32 字节的 base64 文字，放在服务器上的文件里。生成好以后**另外抄一份放在服务器以外**，丢了就解不开了：

```bash
mkdir -p keys && (umask 077; python -c 'import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())' > keys/safety)
```

站点配置文件里这样写：

```toml
[secrets]
safety_key = "file:keys/safety"

[plugins.safety]
args = { key = "secret:safety_key" }
```

不用配置文件就直接传：

```python
kit = Kit(Site(), [Safety(lambda: Path("keys/safety").read_text()), ...])
```

已经在用别的写法的密钥，**不要重新生成**，不然旧密文解不开。把它变成字节传进来，会原样用。`prefix` 和 `actor` 也要和以前一样，写错一个，旧密文全解不开，旧封禁也对不上。例如从晴窗搬来的写成：

```python
Safety(old_key.encode(), prefix="sunpane", actor=lambda user: "owner")
```

上线前先在备份恢复出来的库上，把每处密文都解一遍。启动时会试一小段，但那一段是第一次启动时才存的，第一次就写错了它看不出来。

| 参数 | 写什么 |
|---|---|
| `key` | 主密钥。文字按 base64 解开，必须正好 32 字节；字节原样用，至少 32 字节。也可以给一个函数，启动时才读。没有或长度不对就启动不了。插件不会自己生成了存进数据库：那样拿到数据库就能全部解开 |
| `old` | 换下来的旧主密钥，只用来解开以前的 |
| `prefix` | 混在每把钥匙里的一段字，默认 `eavekit`，用起来以后不能改 |
| `allow` | 从来不封的地址，例如自己家的 |
| `actor` | 一个函数，把操作的人写成记录里的名字，默认是编号 |

需要协议 0.1，数据库用 SQLite、PostgreSQL、MySQL、MariaDB 都行。

不要它：先看有没有别的插件需要 `vault` 或 `safety`，没有再从清单里去掉，重启。

页面用现成的：`import safety from 'eavekit-safety-web/page.js'`，把 `safety(host)` 放进 `createKit` 的 `plugins`。装了插件管理的站点，在后台装上就有。用 `createPage(host, { says })` 自己放页面时，`says` 写成 `{ 动作: 记录 => 一句话 }`，操作记录就显示这句话，没写的照原样显示。

“只记录，不真的封”的开关也能放在设置、侧边栏和首页，站点给了 `host.saveSetting(名字, 值)` 才有，要不要先验证由站点管。`says` 也能写在 `safety(host, { says })` 里。最后放哪，站点里可以调。

## 依赖

不需要别的插件。用到 SunLatch 的限频，安装包在 `vendor/`。

提供两种能力，写法见框架协议第 8 节：

- `vault`：`seal`、`open`、`tag`。用途定了就不能改名。解不开时抛错，不返回空。
- `safety`：`limiter`、`banned`、`strike`、`ban`、`lift`、`audit`，还有给页面看的 `bans`、`today`、`history`。都不提交，跟着调用的一方。
  `audit(db, user, 做什么, 对象="", 细节="", request=None)` 和框架的 `Host.audit` 一样写。`user` 空着记成 `system`，写文字就直接当名字；细节也可以给字典。`request` 不看也不存，免得记下 IP。

站点有 `step_up` 时，解除封禁要先重新验证身份；没有就只看权限。

限频和封禁的来源由站点给。IPv6 一家能换很多地址，站点的 `client_ip` 要按 /64 合并，SunLatch 的 `source_key` 就是做这个的。

`limiter` 记在内存里，重启清零，开几个进程就各记各的。

## 设置

| 键 | 名字 | 默认 | 说明 |
|---|---|---|---|
| `safety_ban` | 可疑的来源怎么办 | `watch` | `watch` 只记录，`enforce` 真的封。先只记录一阵，看看有没有误伤。改回只记录要重新验证身份 |
| `safety_days` | 可疑行为和到期的封禁留几天 | 30 | 1 到 365 |

## 权限

| 键 | 能做什么 | 建议给谁 |
|---|---|---|
| `safety:read` | 看操作记录和封禁 | 管理员 |
| `safety:lift` | 解除封禁 | 管理员 |

## 接口

| 接口 | 谁能调 | 做什么 |
|---|---|---|
| `GET /safety/log` | `safety:read` | 操作记录，新的在前，一次 50 条，`before` 写最后一条的编号往前翻 |
| `GET /safety/bans` | `safety:read` | 还封着的，和最近一天各种可疑行为的次数。来源只给指纹的前 6 位。`enforce` 是现在真封还是只记录 |
| `POST /safety/bans/{ban}/lift` | `safety:lift` | 解除一条 |

## 数据表

前三张的名字从老站点沿用，所以不以插件名开头。

| 表 | 存什么 | 有没有个人信息 |
|---|---|---|
| `audit_log` | 沿用老表。谁、做了什么、对什么、细节 | 看记的一方写什么，密码和正文不要写进来 |
| `security_event` | 沿用老表。可疑行为，来源是指纹 | 没有原始地址 |
| `ban` | 沿用老表。封到什么时候、为什么 | 没有原始地址 |
| `safety_proof` | 用主密钥封的一小段字，启动时核对密钥 | 没有 |

`security_event` 和 `ban` 按 `safety_days` 清。操作记录一直留着。

**操作记录防得住谁**：数据库里有触发器，修改和删除都会报错。平时用的数据库账号如果就是表的主人，它能先拆掉触发器，所以这时只防得了误改。要连站点被攻破也改不了，就用两个账号：主人只在升级时用，跑 `kit.prepare(engine=...)`；平时的账号只给读写数据的权限，MySQL、MariaDB 上不要给 `DROP`，有它就能用 `TRUNCATE` 整张清空，触发器拦不住。SQLite 只有误改这一层。

## 停用和移除

去掉插件后表还在，重新装上照常用。不再要了，先备份，再删上面四张表。主密钥要留到别的插件都不需要它为止。

## 升级记录

### 0.1.7

MySQL、MariaDB 也能用了，在那上面操作记录逐条改、逐条删都会报错，但拦不住 `TRUNCATE` 整张清空；同一个来源也只封一次。MySQL 开着二进制日志时，普通账号建不了触发器：第一次升级用管理员账号做，或者先打开 `log_bin_trust_function_creators`。别的没有变。

要框架 0.1.25。没有升级步骤，能直接退回 0.1.6。

### 0.1.6

前端的写法换成 `blocks`，`safetyPlugin({ menus })` 改成 `safetyPlugin({ blocks })`，页面和地址不变。带上两张截图，插件管理 0.5.0 起在市场里看得到。页面上的时间按站点设的时区写（`host.zone`），站点没说就按设备的。

要框架 0.1.23，它不再认老写法。没有升级步骤。要退回 0.1.5，框架一起退到 0.1.22。

### 0.1.5

带上了图标，后台“插件”页看得到。功能没变，没有升级步骤，能直接退回 0.1.4。

### 0.1.4

写上了标签，简介换成好懂的一句，插件管理 0.3.2 起看得到。功能没变，没有升级步骤，能直接退回 0.1.3。

### 0.1.3

“只记录，不真的封”的开关能放在设置、侧边栏和首页，默认在设置。站点给了 `host.saveSetting` 才有。旧框架不认识这几块，照旧只有整页。没有升级步骤，能直接退回 0.1.2。

### 0.1.2

后台有现成的一页：看封禁和操作记录，解除封禁。`GET /safety/bans` 多给 `enforce`。没有升级步骤，能直接退回 0.1.1。

### 0.1.1

写明了自己是哪个项目，坏了时整个站点不启动，不会没有防护还照常开门。要框架 0.1.10。没有升级步骤，能直接退回 0.1.0。

### 0.1.0

第一版。已经有这三张表的站点直接接上，记录还在；结构要和这里一样，框架不会改列的类型。

从晴窗搬来的，两项设置换了名字，要由站点把值搬过来，不然开着的真封会变回只记录：`ban_mode` 换成 `safety_ban`，`ip_tag_days` 换成 `safety_days`。

## 动手改

```bash
pip install vendor/*.whl
pip install --find-links vendor -e '.[dev]'
pytest && (cd web && node --test)
```

换成 PostgreSQL、MySQL 或 MariaDB 再测一遍。会清空那个库，只能指向专门测试用的空库：

```bash
EAVEKIT_TEST_DB=postgresql+psycopg://用户:密码@127.0.0.1/空库 pytest
```
