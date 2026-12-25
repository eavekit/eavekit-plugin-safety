import assert from 'node:assert/strict'
import { register } from 'node:module'
import { test } from 'node:test'

// 检查时不装 eavekit-web，给最小的替身。认不认得由框架那边拿真的再查一遍
const stub = 'data:text/javascript,' + encodeURIComponent('export const definePlugin = x => x')
register('data:text/javascript,' + encodeURIComponent(`export const resolve = (name, at, next) => name === 'eavekit-web' ? { url: ${JSON.stringify(stub)}, shortCircuit: true } : next(name, at)`))
const { createSafety, safetyPlugin } = await import('./index.js')

const lines = (from, n) => Array.from({ length: n }, (_, i) => ({ id: from - i }))

test('报名字、版本和菜单', () => {
  assert.deepEqual(safetyPlugin(), { name: 'safety', protocol: '0.1', blocks: [] })
})
test('记录一页页往前翻，到头就停', async () => {
  const asked = [], api = { get: async (path, params) => { asked.push([path, params]); return path === '/safety/bans' ? { items: [], today: { x: 1 } } : { items: params ? lines(50, 3) : lines(100, 50) } } }
  const it = createSafety({ api })
  await it.load()
  assert.equal(it.s.more, true)
  await it.older()
  assert.deepEqual([it.s.log.length, it.s.more, it.s.today, asked.at(-1)], [53, false, { x: 1 }, ['/safety/log', { before: 51 }]])
})
test('解除以后重新读一遍', async () => {
  let bans = [{ id: 'a/b' }]
  const it = createSafety({ api: { get: async () => ({ items: bans, today: {} }), post: async path => { assert.equal(path, '/safety/bans/a%2Fb/lift'); bans = [] } } })
  await it.loadBans()
  await it.lift('a/b')
  assert.deepEqual(it.s.bans, [])
})
