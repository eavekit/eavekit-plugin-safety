# 安全防护

一句话的小本子，给新插件当样板。

## 做什么

- 随手记一条短的，列出来看
- 记满了会说一声，不会悄悄丢掉
- 空的每小时自己清掉

不做的：分类、附件、分享。

## 安装和开关

```bash
pip install vendor/*.whl
```

```python
kit = Kit(Site(), [Safety()])
```

需要协议 0.1，数据库用 SQLite 或 PostgreSQL 都行，不用参数。

不要它：从清单里去掉，重启。

## 依赖

没有。

## 设置

| 键 | 名字 | 默认 | 说明 |
|---|---|---|---|
| `safety_max` | 最多几条 | 100 | 到了就不能再写 |

## 权限

| 键 | 能做什么 | 建议给谁 |
|---|---|---|
| `safety:edit` | 写安全防护 | 普通成员 |

## 接口

| 接口 | 谁能调 | 做什么 |
|---|---|---|
| `GET /safety` | 登录 | 列出来 |
| `POST /safety` | `safety:edit` | 写一条，内容放在请求体的 `text`，最多 200 字，满了回 409 |

## 数据表

| 表 | 存什么 | 有没有个人信息 |
|---|---|---|
| `safety_items` | 内容、谁写的 | 有，内容是人写的 |

每小时清掉空的。

## 停用和移除

去掉插件后表还在，重新装上照常用。不再要了，先备份，再删 `safety_items` 表。

## 升级记录

### 0.1.0

第一版，没有升级步骤。

## 动手改

```bash
pip install vendor/*.whl
pip install --find-links vendor -e '.[dev]'
pytest && (cd web && node --test)
```

换成 PostgreSQL 再测一遍。它会清空那个库的 `public`，只能指向空库：

```bash
EAVEKIT_TEST_DB=postgresql+psycopg://用户:密码@127.0.0.1/空库 pytest
```

[怎么测](https://github.com/eavekit/eavekit/blob/main/docs/test-a-plugin.md) · [怎么发版](https://github.com/eavekit/eavekit/blob/main/docs/release.md)
