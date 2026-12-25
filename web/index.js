// 安全防护的前端：只有逻辑，页面由站点写。菜单由站点传进来
export const safetyPlugin = ({ menus = [] } = {}) => ({ name: 'safety', protocol: '0.1', requires: [], menus })

// host.api 见协议第 10 节
export const createSafety = (host) => ({
  list: async () => (await host.api.get('/safety')).rows,
  add: (text) => host.api.post('/safety', { text })
})
