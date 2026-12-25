// 安全防护的前端：看操作记录和封禁，解除封禁。只有逻辑，页面由站点写
import { definePlugin } from 'eavekit-web'

export const safetyPlugin = ({ blocks = [] } = {}) => definePlugin({ name: 'safety', protocol: '0.1', blocks })

const PAGE = 50 // 后端一次给这么多条

/** 用 Vue 的站点把 reactive 传进来，s 变了页面就跟着变 */
export const createSafety = ({ api }, { reactive = x => x } = {}) => {
  const s = reactive({ bans: [], today: {}, enforce: false, log: null, more: false })
  const loadBans = async () => { const got = await api.get('/safety/bans'); s.bans = got.items; s.today = got.today; s.enforce = got.enforce }
  const loadLog = async () => { s.log = (await api.get('/safety/log')).items; s.more = s.log.length === PAGE }
  return {
    s, loadBans, loadLog,
    load: () => Promise.all([loadBans(), loadLog()]),
    async older() { const { items } = await api.get('/safety/log', { before: s.log.at(-1).id }); s.log.push(...items); s.more = items.length === PAGE },
    async lift(id) { await api.post(`/safety/bans/${encodeURIComponent(id)}/lift`); await loadBans() }
  }
}
