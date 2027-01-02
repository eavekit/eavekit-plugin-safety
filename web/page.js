// 现成的安全防护页，在后台安装时由插件管理加载。站点也可以不用它，照 index.js 自己写
import { h, reactive } from 'vue'
import { createSafety, safetyPlugin } from './index.js'
import { ago, inZone, page, stamp, t } from './parts.js'
import { words } from './text.js'

const many = l => l.detail.size || 0, changes = ({ forever, until, reason, ...more }) => [forever ? t('log.forever') : until && t('log.until', { at: stamp(until) }), reason !== undefined && t('log.reason', { reason }), 'enforced' in more && (more.enforced ? t('log.enforce') : t('log.watch'))]
const OWN = {
  'ban.add': l => t('log.ban', { real: l.detail.enforced ? 'yes' : 'no', n: many(l), forever: l.detail.forever ? 'yes' : 'no', reason: l.detail.reason }),
  'ban.change': l => t('log.change', { what: changes(l.detail).filter(Boolean).join(t('sep')) }),
  'ban.lift': () => t('log.lift'),
  'trust.add': l => t('log.trust', { who: l.target, n: many(l) }),
  'trust.remove': l => t('log.distrust', { who: l.target })
}
const plain = v => typeof v === 'object' ? JSON.stringify(v) : String(v)

/** says 是 { 动作: 记录 => 一句话 }，把别的插件记下的动作说成人话。没有的就照原样显示 */
export const createPage = (host, { says = {} } = {}) => {
  inZone(host)
  const safety = createSafety(host, { reactive }), { s } = safety
  // 用到时才找，后装的插件写进 says 的也算数
  const line = l => { const say = [says, OWN].find(w => Object.hasOwn(w, l.action))?.[l.action](l); return say ? [say] : [[l.action, l.target].filter(Boolean).join(' '), Object.entries(l.detail || {}).map(([k, v]) => k === 'text' ? plain(v) : t('colon', { key: k, value: plain(v) })).join(t('sep'))] }
  const bans = k => {
    const today = Object.entries(s.today).map(([kind, n]) => t('times', { kind, n })).join(t('sep'))
    return [
      h('p', s.enforce ? t('enforcing') : t('watching')),
      today && h('p', t('today', { what: today })),
      s.bans.length ? h('ul', s.bans.map(b => k.row(b.id, t('source', { who: b.who }), b.forever ? t('ban.forever', { reason: b.reason, real: b.enforced ? 'yes' : 'no' }) : t('ban.until', { reason: b.reason, real: b.enforced ? 'yes' : 'no', at: stamp(b.until) }), host.can('safety:lift')
        ? [k.sure(b.id, t('lift'), t('lift.why'), t('lift'), async () => { await safety.lift(b.id); await safety.loadLog(); k.say(t('lifted')) })] : []))) : k.none(t('none.bans'))
    ]
  }
  const log = k => s.log.length ? [
    h('ul', s.log.map(l => { const [name, more] = line(l); return k.row(l.id, name, [more, h('small', { title: stamp(l.at) }, t('actor', { who: l.actor, ago: ago(l.at) }))]) })),
    s.more && h('p', k.act(t('more'), safety.older))
  ] : k.none(t('none.log'))
  return page('safety', () => t('page.title'), {
    state: { tab: 'bans' }, load: () => safety.load(),
    view: k => [k.tabs(k.s.tab, [['bans', t('tab.bans', { n: s.bans.length })], ['log', t('tab.log')]], to => { k.s.tab = to }), k.s.tab === 'bans' ? bans(k) : log(k)]
  })
}

/** 只记录还是真的封，一个开关。改要重新验证身份的，由站点的 saveSetting 去问 */
export const createWatch = host => {
  inZone(host)
  const safety = createSafety(host, { reactive }), { s } = safety
  return page('safety', () => t('watch.title'), {
    small: true, load: safety.loadBans, again: () => host.changed?.('/safety'),
    view: k => h('label', [h('input', { type: 'checkbox', role: 'switch', checked: !s.enforce, disabled: k.s.busy, onChange: e => {
      const box = e.target, watch = box.checked
      k.run(async () => { try { await host.saveSetting('safety_ban', watch ? 'watch' : 'enforce') } finally { await safety.loadBans(); box.checked = !s.enforce } })
    } }), ` ${t('only.watch')}`])
  })
}

export default (host, options) => safetyPlugin({
  blocks: [
    { id: 'all', path: '/safety', title: '安全防护', label: () => words(host)('page.title'), component: createPage(host, options), fits: ['page', 'settings'], perm: 'safety:read' }, // i18n: 旧版框架只认 title
    // 站点没给存设置的办法，就没有这一块
    ...host.saveSetting ? [{ id: 'watch', title: '可疑来源', label: () => words(host)('watch.title'), component: createWatch(host), fits: ['settings', 'side', 'home'], at: ['settings'], perm: 'safety:read' }] : [] // i18n: 旧版框架只认 title
  ]
})
