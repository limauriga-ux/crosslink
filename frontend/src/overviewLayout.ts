// Layout is a local UI preference, independent of daemon and connection state.
export const cards = {
  switches: '独立开关', connection: '企业连接', nodes: '企业节点', proxy: '公网代理',
  traffic: '流量统计', boundary: '企业路由边界', diagnostics: '连接诊断',
} as const
export type CardID = keyof typeof cards
export interface Tile { id: CardID; wide: boolean; tall: boolean }
export const layoutKey = 'crosslink.overview.layout.v1'
export function defaultLayout(): Tile[] {
  return (Object.keys(cards) as CardID[]).map(id => ({ id, wide: id === 'switches', tall: false }))
}
export function readLayout(raw: string | null): Tile[] {
  const defaults = defaultLayout()
  let entries: unknown
  try { entries = raw && JSON.parse(raw) } catch { return defaults }
  if (!Array.isArray(entries)) return defaults
  const result: Tile[] = []
  for (const entry of entries) {
    if (!entry || typeof entry.id !== 'string' || !Object.hasOwn(cards, entry.id) || result.some(t => t.id === entry.id)) continue
    const fallback = defaults.find(t => t.id === entry.id)!
    result.push({ id: fallback.id, wide: typeof entry.wide === 'boolean' ? entry.wide : fallback.wide, tall: entry.tall === true })
  }
  return result.concat(defaults.filter(t => !result.some(s => s.id === t.id)))
}
