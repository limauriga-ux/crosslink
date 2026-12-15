// Layout is a local UI preference, independent of daemon and connection state.
export const cards = {
  switches: '独立开关', proxy: '公网代理', runtime: '运行状态', egress: '出口 IP 与链路', traffic: '流量统计',
  boundary: '企业路由边界', diagnostics: '连接诊断',
} as const
export type CardID = keyof typeof cards
export interface Tile { id: CardID; wide: boolean; height: number | null }
export const layoutKey = 'crosslink.overview.layout.v1'
export const minTileHeight = 140
export const maxTileHeight = 900
export function defaultLayout(): Tile[] {
  return (Object.keys(cards) as CardID[]).map(id => ({ id, wide: id === 'switches', height: null }))
}
function validHeight(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value)
    ? Math.min(maxTileHeight, Math.max(minTileHeight, Math.round(value)))
    : null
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
    // v1 stored a boolean `tall`; map it to a concrete height so older saved
    // layouts keep working instead of silently losing their height choice.
    const height = entry.height !== undefined
      ? validHeight(entry.height)
      : entry.tall === true ? 420 : null
    result.push({ id: fallback.id, wide: typeof entry.wide === 'boolean' ? entry.wide : fallback.wide, height })
  }
  return result.concat(defaults.filter(t => !result.some(s => s.id === t.id)))
}
