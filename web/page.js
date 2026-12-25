// 现成的安全防护页，在后台安装时由插件管理加载。站点也可以不用它，照 index.js 自己写
import { h, reactive } from 'vue'
import { definePlugin } from 'eavekit-web'
import { createSafety, safetyPlugin } from './index.js'
import { ago, page, stamp } from './parts.js'

const OWN = { 'ban.add': l => `${l.detail.enforced ? '封了' : '记下'}一个来源：${l.detail.reason}`, 'ban.lift': () => '解除了一条封禁' }
const plain = v => typeof v === 'object' ? JSON.stringify(v) : String(v)

/** says 是 { 动作: 记录 => 一句话 }，把别的插件记下的动作说成人话。没有的就照原样显示 */
export const createPage = (host, { says = {} } = {}) => {
  const safety = createSafety(host, { reactive }), { s } = safety, words = { ...OWN, ...says }
  const line = l => { const say = Object.hasOwn(words, l.action) && words[l.action](l); return say ? [say] : [[l.action, l.target].filter(Boolean).join(' '), Object.entries(l.detail || {}).map(([k, v]) => k === 'text' ? plain(v) : `${k}：${plain(v)}`).join('，')] }
  const bans = k => {
    const today = Object.entries(s.today).map(([kind, n]) => `${kind} ${n} 次`).join('，')
    return [
      h('p', s.enforce ? '可疑的来源会真的封掉' : '现在只记录，不真的封。要真封，在设置里改'),
      today && h('p', `近一天：${today}`),
      s.bans.length ? h('ul', s.bans.map(b => k.row(b.id, `来源 ${b.who}`, `${b.reason}，${b.enforced ? '封' : '只记录，留'}到 ${stamp(b.until)}`, host.can('safety:lift')
        ? [k.sure(b.id, '解除', '解除这一条？', '解除', async () => { await safety.lift(b.id); await safety.loadLog(); k.say('解除了一条封禁') })] : []))) : k.none('没有被封的来源')
    ]
  }
  const log = k => s.log.length ? [
    h('ul', s.log.map(l => { const [name, more] = line(l); return k.row(l.id, name, [more, h('small', { title: stamp(l.at) }, `${l.actor}，${ago(l.at)}`)]) })),
    s.more && h('p', k.act('更早的', safety.older))
  ] : k.none('还没有记录')
  return page('safety', '安全防护', {
    state: { tab: 'bans' }, load: () => safety.load(),
    view: k => [k.tabs(k.s.tab, [['bans', s.bans.length ? `封禁 ${s.bans.length}` : '封禁'], ['log', '操作记录']], t => { k.s.tab = t }), k.s.tab === 'bans' ? bans(k) : log(k)]
  })
}

export default host => definePlugin(safetyPlugin({ menus: [{ path: '/safety', title: '安全防护', component: createPage(host) }] }))
