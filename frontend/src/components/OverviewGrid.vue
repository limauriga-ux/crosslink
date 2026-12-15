<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { cards, defaultLayout, layoutKey, maxTileHeight, minTileHeight, readLayout, type CardID, type Tile } from '../overviewLayout'

const props = defineProps<{ editing: boolean; hidden: CardID[] }>()
const layout = ref(defaultLayout())
const storageError = ref(false)
try { layout.value = readLayout(localStorage.getItem(layoutKey)) } catch { storageError.value = true }
watch(layout, value => {
  try { localStorage.setItem(layoutKey, JSON.stringify(value)); storageError.value = false }
  catch { storageError.value = true }
}, { deep: true })
const visible = computed(() => layout.value.filter(tile => !props.hidden.includes(tile.id)))
const dragged = ref<CardID | null>(null)
const over = ref<CardID | null>(null)
const widthResize = ref<{ id: CardID; startX: number; startWidth: number; gridWidth: number; direction: number } | null>(null)
const heightResize = ref<{ id: CardID; startY: number; startHeight: number } | null>(null)
function move(from: CardID, to: CardID) {
  const items = layout.value
  const a = items.findIndex(t => t.id === from), b = items.findIndex(t => t.id === to)
  if (a >= 0 && b >= 0 && a !== b) items.splice(b, 0, items.splice(a, 1)[0])
}
function tileElement(target: EventTarget | null): HTMLElement | null {
  return (target as HTMLElement | null)?.closest<HTMLElement>('[data-module]') ?? null
}
function drag(e: PointerEvent, id: CardID) {
  if (!props.editing || !e.isPrimary || e.button !== 0) return
  const handle = e.currentTarget as HTMLElement
  handle.setPointerCapture(e.pointerId)
  dragged.value = id
}
function atPointer(e: PointerEvent) {
  const id = document.elementFromPoint(e.clientX, e.clientY)?.closest<HTMLElement>('[data-module]')?.dataset.module
  return visible.value.find(tile => tile.id === id)?.id ?? null
}
function dragOver(e: PointerEvent) {
  if (!dragged.value || !e.isPrimary) return
  const scroller = (e.currentTarget as HTMLElement).closest('main')
  if (scroller) {
    const bounds = scroller.getBoundingClientRect()
    if (e.clientY < bounds.top + 32) scroller.scrollTop -= 16
    else if (e.clientY > bounds.bottom - 32) scroller.scrollTop += 16
  }
  over.value = atPointer(e)
}
function endDrag() { dragged.value = null; over.value = null }
function drop(e: PointerEvent) {
  if (!e.isPrimary) return
  const target = atPointer(e)
  if (props.editing && dragged.value && target) move(dragged.value, target)
  endDrag()
}
// Horizontal handles snap between half and full width. The left handle
// reverses the drag direction so a right-column half tile can still expand
// leftwards into a full-width tile; the right handle shrinks a wide tile.
function startWidthResize(e: PointerEvent, tile: Tile, direction: number) {
  if (!props.editing || !e.isPrimary || e.button !== 0) return
  const handle = e.currentTarget as HTMLElement
  const element = tileElement(handle)
  const grid = handle.closest<HTMLElement>('.dashboard-grid')
  if (!element || !grid) return
  handle.setPointerCapture(e.pointerId)
  widthResize.value = {
    id: tile.id,
    startX: e.clientX,
    startWidth: element.getBoundingClientRect().width,
    gridWidth: grid.getBoundingClientRect().width,
    direction,
  }
  e.stopPropagation()
}
function moveWidthResize(e: PointerEvent) {
  const state = widthResize.value
  if (!state || !e.isPrimary) return
  const tile = layout.value.find(item => item.id === state.id)
  if (!tile) return
  const targetWidth = state.startWidth + (e.clientX - state.startX) * state.direction
  tile.wide = targetWidth > state.gridWidth * 0.72
}
function endWidthResize() { widthResize.value = null }
function startHeightResize(e: PointerEvent, tile: Tile) {
  if (!props.editing || !e.isPrimary || e.button !== 0) return
  const handle = e.currentTarget as HTMLElement
  const element = tileElement(handle)
  if (!element) return
  handle.setPointerCapture(e.pointerId)
  heightResize.value = { id: tile.id, startY: e.clientY, startHeight: element.getBoundingClientRect().height }
  e.stopPropagation()
}
function moveHeightResize(e: PointerEvent) {
  const state = heightResize.value
  if (!state || !e.isPrimary) return
  const tile = layout.value.find(item => item.id === state.id)
  if (!tile) return
  const next = Math.round(state.startHeight + (e.clientY - state.startY))
  tile.height = Math.min(maxTileHeight, Math.max(minTileHeight, next))
}
function endHeightResize() { heightResize.value = null }
function reset() { layout.value = defaultLayout() }
</script>
<template>
  <div v-if="editing" class="layout-note"><span>拖动模块名排序；拖动卡片左右边界调宽度、底部边界调高度（双击底部恢复自动高度）。自动保存在本机。</span><button type="button" @click="reset">恢复默认布局</button></div>
  <p v-if="storageError" role="status">当前窗口无法保存布局，调整仅本次有效。</p>
  <div class="dashboard-grid">
    <section v-for="(tile, i) in visible" :key="tile.id" :aria-label="cards[tile.id]" :data-module="tile.id"
      class="dash-tile" :class="{wide:tile.wide, editing, fixed:tile.height !== null, 'drop-target':over===tile.id && dragged!==tile.id}"
      :style="tile.height !== null ? { height: `${tile.height}px` } : undefined">
      <div v-if="editing" class="tile-tools">
        <span class="handle" @pointerdown.prevent="drag($event, tile.id)" @pointermove="dragOver" @pointerup="drop" @lostpointercapture="endDrag" @pointercancel="endDrag">⠿ {{ cards[tile.id] }}</span>
        <button type="button" :aria-label="`前移${cards[tile.id]}`" :disabled="i===0" @click="move(tile.id, visible[i-1].id)">←</button>
        <button type="button" :aria-label="`后移${cards[tile.id]}`" :disabled="i===visible.length-1" @click="move(tile.id, visible[i+1].id)">→</button>
        <button type="button" :aria-label="`切换${cards[tile.id]}宽度`" :aria-pressed="tile.wide" @click="tile.wide=!tile.wide">{{ tile.wide ? '全宽' : '半宽' }}</button>
        <button v-if="tile.height !== null" type="button" :aria-label="`恢复${cards[tile.id]}自动高度`" @click="tile.height=null">自动高度</button>
      </div>
      <div class="tile-body" tabindex="0" :aria-label="`${cards[tile.id]}内容`"><slot :name="tile.id" /></div>
      <template v-if="editing">
        <span class="resize-handle resize-x resize-left" title="拖动调整宽度" aria-hidden="true"
          @pointerdown.prevent="startWidthResize($event, tile, -1)" @pointermove="moveWidthResize" @pointerup="endWidthResize" @lostpointercapture="endWidthResize" @pointercancel="endWidthResize" />
        <span class="resize-handle resize-x resize-right" title="拖动调整宽度" aria-hidden="true"
          @pointerdown.prevent="startWidthResize($event, tile, 1)" @pointermove="moveWidthResize" @pointerup="endWidthResize" @lostpointercapture="endWidthResize" @pointercancel="endWidthResize" />
        <span class="resize-handle resize-y" title="拖动调整高度；双击恢复自动高度" aria-hidden="true"
          @pointerdown.prevent="startHeightResize($event, tile)" @pointermove="moveHeightResize" @pointerup="endHeightResize" @lostpointercapture="endHeightResize" @pointercancel="endHeightResize" @dblclick="tile.height=null" />
      </template>
    </section>
  </div>
</template>
<style scoped>
.dashboard-grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); grid-auto-flow:row dense; align-items:stretch; gap:10px; }
.dash-tile { position:relative; min-width:0; min-height:0; display:flex; flex-direction:column; container-type:inline-size; }
.wide { grid-column:1/-1; }
.tile-body { flex:1 1 auto; min-width:0; min-height:0; overflow:auto; overflow-wrap:anywhere; display:flex; flex-direction:column; }
.tile-body > :deep(.card), .tile-body > :deep(.diag-card) { flex:1 1 auto; box-sizing:border-box; }
.fixed .tile-body { overflow:auto; }
.tile-body:focus-visible { outline:2px solid var(--ec-primary); outline-offset:-2px; }
.editing { outline:1px dashed var(--ec-primary); border-radius:var(--ec-radius); }
.tile-tools,.layout-note { display:flex; align-items:center; gap:4px; flex-wrap:wrap; }
.tile-tools { padding:6px; font-size:12px; background:var(--ec-bg-soft); }
.layout-note { justify-content:space-between; color:var(--ec-text-2); }
button { border:1px solid var(--ec-border); background:var(--ec-panel); color:var(--ec-text-1); border-radius:5px; padding:3px 7px; cursor:pointer; }
button[disabled] { opacity:.4; cursor:default; }
.drop-target { outline:2px solid var(--ec-primary); }
.handle { cursor:grab; user-select:none; touch-action:none; margin-right:auto; }
.handle:active { cursor:grabbing; }
.resize-handle { position:absolute; z-index:3; touch-action:none; }
.resize-x { top:0; bottom:0; width:10px; cursor:col-resize; }
.resize-left { left:-5px; }
.resize-right { right:-5px; }
.resize-y { left:0; right:0; bottom:-5px; height:10px; cursor:row-resize; }
.resize-handle::after { content:''; position:absolute; border-radius:3px; background:var(--ec-primary); opacity:0; transition:opacity .12s; }
.resize-x::after { left:4px; top:50%; width:2px; height:28px; transform:translateY(-50%); }
.resize-y::after { top:4px; left:50%; width:28px; height:2px; transform:translateX(-50%); }
.resize-handle:hover::after, .resize-handle:active::after { opacity:.9; }
@media (max-width:760px) { .dashboard-grid {grid-template-columns:minmax(0,1fr)} .resize-x {display:none} }
</style>
