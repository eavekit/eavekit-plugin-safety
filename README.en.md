<img src="docs/banner.svg" width="100%" alt="Safeguards: keys kept safe, and a record of everyone who touched anything">

# Safeguards

[简体中文](README.md) | English

[![Version](https://img.shields.io/github/v/release/eavekit/eavekit-plugin-safety?label=Version)](https://github.com/eavekit/eavekit-plugin-safety/releases/latest)
[![Tests](https://img.shields.io/github/actions/workflow/status/eavekit/eavekit-plugin-safety/check.yml?event=pull_request&label=Tests)](https://github.com/eavekit/eavekit-plugin-safety/actions/workflows/check.yml)
[![Framework](https://img.shields.io/badge/dynamic/regex?url=https%3A%2F%2Fraw.githubusercontent.com%2Feavekit%2Feavekit-plugin-safety%2Fmain%2Fpyproject.toml&search=eavekit%3E%3D%28%5B0-9.%5D%2B%29&replace=%E2%89%A5%20$1&label=Framework&color=blue)](https://github.com/eavekit/eavekit/releases)
[![Python](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Feavekit%2Feavekit-plugin-safety%2Fmain%2Fpyproject.toml&label=Python)](https://www.python.org/downloads/)
[![License](https://img.shields.io/github/license/eavekit/eavekit-plugin-safety?label=License)](LICENSE)

Provides encryption, rate limits, bans and a tamper-resistant audit log.

## What it does

- Derives a key for each purpose from one master key. What's encrypted for one purpose can't be decrypted for another.
- Calculates fingerprints that can't be reversed, so email and IP addresses can be checked for duplicates and rate limited without storing them.
- Limits how often requests are made. Suspicious behavior several times within an hour leads to a ban, and each further ban lasts longer. By default it only logs and doesn't ban.
- Keeps an audit log that can only be added to. The database refuses to change or delete entries.
- Available in Simplified Chinese and English.

It doesn't handle signing in (use the Login plugin), protect against traffic attacks, or ban by country.

## Install and turn on

Requires protocol 0.1 and framework 0.1.33. Supports SQLite, PostgreSQL, MySQL and MariaDB.

```bash
pip install vendor/*.whl
```

The master key is 32 bytes written as base64 text, kept in a file on the server. After you create it, **keep another copy somewhere other than the server**. If you lose it, nothing can be decrypted:

```bash
mkdir -p keys && (umask 077; python -c 'import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())' > keys/safety)
```

Fill in your site's configuration file:

```toml
[secrets]
safety_key = "file:keys/safety"

[plugins.safety]
args = { key = "secret:safety_key" }
```

Without a configuration file, pass it in directly:

```python
kit = Kit(Site(), [Safety(lambda: Path("keys/safety").read_text()), ...])
```

| Argument | Description |
|---|---|
| `key` | The master key. Text is decoded as base64 and has to be exactly 32 bytes. Bytes are used as they are, at least 32 of them. You can also pass in a function, which is called only at startup. It doesn't start if the key is missing or has the wrong length. The plugin won't create one and keep it in the database, because then anyone who gets the database could decrypt everything |
| `old` | Master keys you've replaced, used only to decrypt earlier content |
| `prefix` | Text that goes into deriving every key, `eavekit` by default. Can't be changed once in use |
| `allow` | Addresses that are never banned, such as your own network |
| `actor` | A function that turns the person acting into the name in the log, by default their ID. Sites with several administrators should tell people apart, so don't return a fixed name |

On a site with Plugin Manager, install it from the admin panel and it's ready to use. To add the page yourself:

```js
import safety from 'eavekit-safety-web/page.js'
```

Put `safety(host)` in the `plugins` of `createKit`. To place the page on its own, use `createPage(host, { says })`. With `says` written as `{ action: record => sentence }`, the audit log shows those descriptions. Actions you don't provide are shown as they are. You can also write `says` in `safety(host, { says })`.

The “Log only, don't ban” switch can go in settings, in the sidebar or on the home page. Choose the place in your site. It's shown only if the site provides `host.saveSetting(name, value)`. Your site decides whether identity has to be verified.

To stop using it, make sure no other plugin needs `vault` or `safety`, then remove it from the list and restart.

### Use a key you already have

If you already have a key in another format, **don't create a new one**, or earlier content can't be decrypted. Turn the key into bytes and pass it in, and it's used as it is. `prefix` and `actor` also have to be the same as before. If either is wrong, none of the earlier encrypted content can be decrypted, and earlier bans no longer match. For example, when moving from SunPane:

```python
Safety(old_key.encode(), prefix="sunpane", actor=lambda user: "owner")
```

Before going live, decrypt every piece of encrypted content on a database restored from a backup. The plugin checks a short piece of content at startup, but that's saved only the first time it starts, so it can't notice if the key was wrong from the beginning.

## Dependencies

No other plugin is required. Rate limits use SunLatch, whose package is in `vendor/`.

- Optional: if the site provides `step_up`, lifting a ban needs identity verified again. Without it, only the permission is checked.
- For other plugins: two capabilities, described in section 8 of the framework's protocol.
  - `vault`: `seal`, `open`, `tag`. A purpose can't be renamed once chosen. If something can't be decrypted, an error is raised instead of returning nothing.
  - `safety`: `limiter`, `banned`, `strike`, `ban`, `lift` and `audit`, and for pages `bans`, `today` and `history`. None of them commits the transaction. The caller does. Since 0.1.9 there are also the functions below, for plugins that manage bans and allowlists themselves. Sources are always fingerprints:

    | Function | What it does |
    |---|---|
    | `ban(db, source, reason, user=None, seconds=None, *, forever=False, covers=(), enforced=None)` | Bans. `seconds` is how long and `forever` is permanent. Without either, each ban lasts longer than the last. `enforced` says whether this one is enforced or only logged, and follows the setting if left out (since 0.1.11). When a ban is enforced, earlier log-only ones don't count, and it replaces a log-only ban on the same source that hasn't expired. To ban an IP range, put the fingerprint of every source in it in `covers`. Active ranges can have up to 262,144 in total, and more raises `ValueError` |
    | `change(db, id, user, reason=None, seconds=None, forever=False, enforce=False)` | Changes the reason and length. `enforce` changes a log-only ban to the way bans are handled now |
    | `find(db, sources)` | Returns the latest ban for each source, including bans on its IP range. `active` says whether it applies, and `times` is the number of bans, without log-only ones when bans are enforced |
    | `past(db, sources)` | Returns all bans kept for each source, oldest first (since 0.1.11) |
    | `get(db, ids)`, `live(db, skip=0, most=50, forever=False)` | Looks up by ID, and lists bans that haven't been lifted |
    | `trust(db, source, user, covers=())`, `distrust(db, source, user)` | Adds to and removes from the allowlist, and returns whether anything changed. Both also lift bans that haven't expired. To add an IP range, put the fingerprint of every source in it in `covers` (since 0.1.11), with the same limit as for bans |
    | `trusted(db, sources)` | Returns those that are on the allowlist, including addresses in the `allow` argument |
    | `trusts(db, sources)` | The same, and also says which allowlist entries apply to each (since 0.1.11) |

- `audit(db, user, action, target="", details="", request=None)` is written the same way as the framework's `Host.audit`. With an empty `user`, `system` is recorded, and text is used as the name directly. The details can also be a dictionary. Reasons, kinds of suspicious behavior and details can be text from `T()`, which is stored together with its other languages and returned with them (since 0.1.12). `request` is neither read nor stored, so that no IP address is recorded.
- Sources for rate limits and bans are calculated with `tag("ip", address)`. One user's IPv6 address can change often, so addresses are merged by /64. If your site already merges them, the result is the same.
- `limiter` is kept in memory. It starts again at zero after a restart, and each process counts separately.

## Settings

| Key | Name | Default | Description |
|---|---|---|---|
| `safety_ban` | Suspicious sources | `watch` | `watch` only logs and `enforce` bans. We recommend only logging for a while, until you're sure nothing is flagged by mistake. Changing back to only logging needs identity verified |
| `safety_days` | Keep records for | 30 | In days, 1 to 365 |

## Permissions

| Key | What it allows | Suggested for |
|---|---|---|
| `safety:read` | View the audit log and bans | Administrators |
| `safety:lift` | Lift bans | Administrators |

## API

| Route | Who can call it | What it does |
|---|---|---|
| `GET /safety/log` | `safety:read` | Returns the audit log, newest first, 50 at a time. To continue, set `before` to the ID of the last entry |
| `GET /safety/bans` | `safety:read` | Returns active bans and how often each kind of suspicious behavior occurred in the last day. Only the first 6 characters of a source's fingerprint are returned. `enforce` says whether bans are enforced or only logged |
| `POST /safety/bans/{ban}/lift` | `safety:lift` | Lifts a ban |

## Tables

The first three tables keep the names from an earlier site, so they don't start with the plugin's name.

| Table | What it stores | Personal data |
|---|---|---|
| `audit_log` | Existing table. Who acted, the action, its target and details | Depends on what the caller writes. Don't write passwords or full text |
| `security_event` | Existing table. Suspicious behavior, with sources as fingerprints | No original addresses |
| `ban` | Existing table. When each ban ends and why | No original addresses |
| `safety_range` | The fingerprint of every source in a banned IP range | No original addresses |
| `safety_trust` | The allowlist, with sources as fingerprints | No original addresses |
| `safety_trust_range` | The fingerprint of every source in an allowed IP range | No original addresses |
| `safety_proof` | A short piece of content encrypted with the master key, used to check the key at startup | No |

`security_event` and `ban` are cleaned up after `safety_days`, and `safety_range` together with its ban. Permanent bans stay until they're lifted, and are cleaned up that many days later. Allowlist entries stay until you remove them, and the audit log is kept forever.

**How far the audit log is protected**: triggers in the database refuse changes and deletions. If the everyday database account owns the table, it can remove the triggers first, so this only protects against mistakes. If the log should be safe even when your site is broken into, use two accounts: the owner only for upgrades, running `kit.prepare(engine=...)`, and an everyday account that's only allowed to read and write data. On MySQL and MariaDB, don't give it `DROP`, because `TRUNCATE` could then empty the whole table and triggers can't stop that. On SQLite, it only protects against mistakes.

## Disable and remove

The tables are kept after you disable the plugin, and work as before when you install it again. If you no longer need it, back up first, then drop the seven tables above. Keep the master key until no other plugin uses it.

## Upgrade notes

For what changed in each version, how to upgrade and whether you can roll back, see [CHANGELOG.md](CHANGELOG.md) (Chinese).

## Development

```bash
pip install vendor/*.whl
pip install --find-links vendor -e '.[dev]'
pytest && (cd web && node --test)
```

Testing on PostgreSQL, MySQL or MariaDB wipes the target database, so point it only at an empty one kept for testing:

```bash
EAVEKIT_TEST_DB=postgresql+psycopg://user:password@127.0.0.1/empty pytest
```

## License

[Apache-2.0](LICENSE)
