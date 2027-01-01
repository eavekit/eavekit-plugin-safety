// 现成的安全防护页，在后台安装时由插件管理加载。站点也可以不用它，照 index.js 自己写
import { h, reactive } from 'vue'
import { createSafety, safetyPlugin } from './index.js'
import { ago, inZone, page, stamp } from './parts.js'

const OWN = { 'ban.add': l => `${l.detail.enforced ? '封禁' : '记录'}可疑来源${l.detail.size ? `（${l.detail.size} 个地址）` : ''}${l.detail.forever ? '，永久' : ''}：${l.detail.reason}`, 'ban.change': l => `修改一条封禁：${[l.detail.forever ? '改为永久' : l.detail.until && `有效期至 ${stamp(l.detail.until)}`, l.detail.reason !== undefined && `原因改为“${l.detail.reason}”`, 'enforced' in l.detail && (l.detail.enforced ? '改为执行' : '改为仅记录')].filter(Boolean).join('，')}`, 'ban.lift': () => '解除一条封禁', 'trust.add': l => `将来源 ${l.target} 加入白名单${l.detail.size ? `（${l.detail.size} 个地址）` : ''}`, 'trust.remove': l => `将来源 ${l.target} 移出白名单` }
const plain = v => typeof v === 'object' ? JSON.stringify(v) : String(v)

/** says 是 { 动作: 记录 => 一句话 }，把别的插件记下的动作说成人话。没有的就照原样显示 */
export const createPage = (host, { says = {} } = {}) => {
  inZone(host)
  const safety = createSafety(host, { reactive }), { s } = safety
  // 用到时才找，后装的插件写进 says 的也算数
  const line = l => { const say = [says, OWN].find(w => Object.hasOwn(w, l.action))?.[l.action](l); return say ? [say] : [[l.action, l.target].filter(Boolean).join(' '), Object.entries(l.detail || {}).map(([k, v]) => k === 'text' ? plain(v) : `${k}：${plain(v)}`).join('，')] }
  const bans = k => {
    const today = Object.entries(s.today).map(([kind, n]) => `${kind} ${n} 次`).join('，')
    return [
      h('p', s.enforce ? '可疑来源会被封禁' : '当前仅记录，不执行封禁。可在设置中更改'),
      today && h('p', `最近 24 小时：${today}`),
      s.bans.length ? h('ul', s.bans.map(b => k.row(b.id, `来源 ${b.who}`, `${b.reason}，${b.forever ? (b.enforced ? '永久封禁' : '仅记录，永久') : `${b.enforced ? '封禁' : '仅记录，保留'}至 ${stamp(b.until)}`}`, host.can('safety:lift')
        ? [k.sure(b.id, '解除', '解除后，此来源可以立即重新访问', '解除', async () => { await safety.lift(b.id); await safety.loadLog(); k.say('已解除封禁') })] : []))) : k.none('暂无封禁')
    ]
  }
  const log = k => s.log.length ? [
    h('ul', s.log.map(l => { const [name, more] = line(l); return k.row(l.id, name, [more, h('small', { title: stamp(l.at) }, `${l.actor}，${ago(l.at)}`)]) })),
    s.more && h('p', k.act('加载更多', safety.older))
  ] : k.none('暂无记录')
  return page('safety', '安全防护', {
    state: { tab: 'bans' }, load: () => safety.load(),
    view: k => [k.tabs(k.s.tab, [['bans', s.bans.length ? `封禁 ${s.bans.length}` : '封禁'], ['log', '操作日志']], t => { k.s.tab = t }), k.s.tab === 'bans' ? bans(k) : log(k)]
  })
}

/** 只记录还是真的封，一个开关。改要重新验证身份的，由站点的 saveSetting 去问 */
export const createWatch = host => {
  const safety = createSafety(host, { reactive }), { s } = safety
  return page('safety', '可疑来源', {
    small: true, load: safety.loadBans, again: () => host.changed?.('/safety'),
    view: k => h('label', [h('input', { type: 'checkbox', role: 'switch', checked: !s.enforce, disabled: k.s.busy, onChange: e => {
      const box = e.target, watch = box.checked
      k.run(async () => { try { await host.saveSetting('safety_ban', watch ? 'watch' : 'enforce') } finally { await safety.loadBans(); box.checked = !s.enforce } })
    } }), ' 仅记录，不封禁'])
  })
}

export default (host, options) => safetyPlugin({
  blocks: [
    { id: 'all', path: '/safety', title: '安全防护', component: createPage(host, options), fits: ['page', 'settings'], perm: 'safety:read' },
    // 站点没给存设置的办法，就没有这一块
    ...host.saveSetting ? [{ id: 'watch', title: '可疑来源', component: createWatch(host), fits: ['settings', 'side', 'home'], at: ['settings'], perm: 'safety:read' }] : []
  ]
})
