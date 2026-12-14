<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { cards, defaultLayout, layoutKey, readLayout, type CardID } from '../overviewLayout'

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
function move(from: CardID, to: CardID) {
  const items = layout.value
  const a = items.findIndex(t => t.id === from), b = items.findIndex(t => t.id === to)
  if (a >= 0 && b >= 0 && a !== b) items.splice(b, 0, items.splice(a, 1)[0])
}
const over = ref<CardID | null>(null)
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
function reset() { layout.value = defaultLayout() }
</script>
<template>
  <div v-if="editing" class="layout-note"><span>拖动模块名或用箭头排序；宽度和高度分别调整，自动保存在本机。</span><button type="button" @click="reset">恢复默认布局</button></div>
  <p v-if="storageError" role="status">当前窗口无法保存布局，调整仅本次有效。</p>
  <div class="dashboard-grid">
    <section v-for="(tile, i) in visible" :key="tile.id" :aria-label="cards[tile.id]" :data-module="tile.id"
      class="dash-tile" :class="{wide:tile.wide, tall:tile.tall, editing, 'drop-target':over===tile.id && dragged!==tile.id}">
      <div v-if="editing" class="tile-tools">
        <span class="handle" @pointerdown.prevent="drag($event, tile.id)" @pointermove="dragOver" @pointerup="drop" @lostpointercapture="endDrag" @pointercancel="endDrag">⠿ {{ cards[tile.id] }}</span>
        <button type="button" :aria-label="`前移${cards[tile.id]}`" :disabled="i===0" @click="move(tile.id, visible[i-1].id)">←</button>
        <button type="button" :aria-label="`后移${cards[tile.id]}`" :disabled="i===visible.length-1" @click="move(tile.id, visible[i+1].id)">→</button>
        <button type="button" :aria-label="`切换${cards[tile.id]}宽度`" :aria-pressed="tile.wide" @click="tile.wide=!tile.wide">{{ tile.wide ? '全宽' : '半宽' }}</button>
        <button type="button" :aria-label="`切换${cards[tile.id]}高度`" :aria-pressed="tile.tall" @click="tile.tall=!tile.tall">{{ tile.tall ? '加高' : '紧凑' }}</button>
      </div>
      <div class="tile-body" tabindex="0" :aria-label="`${cards[tile.id]}内容`"><slot :name="tile.id" /></div>
    </section>
  </div>
</template>
<style scoped>
.dashboard-grid { display:grid; grid-template-columns: repeat(2,minmax(0,1fr)); align-items:start; gap:10px; }
.dash-tile { min-width:0; container-type:inline-size; }
.wide { grid-column:1/-1; }
.tile-body { min-width:0; overflow-wrap:anywhere; max-height:22rem; overflow:auto; }
.tall .tile-body { min-height:18rem; max-height:36rem; display:grid; }
.tall :deep(.nodes-grid) { max-height:27rem; }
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
@media (max-width:760px) { .dashboard-grid {grid-template-columns:minmax(0,1fr)} }
</style>
