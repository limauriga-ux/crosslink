<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue'
import { Power, Server, Zap } from '@lucide/vue'
import { useMessage } from 'naive-ui'
import { api } from '../api/client'
import { isSessionExpiredError } from '../corplinkAuth'
import { useAppStore } from '../stores/app'
import type { VPNNode } from '../types'

const emit = defineEmits<{ 'select-node': [node: VPNNode]; 'relogin': [] }>()
const store = useAppStore()
const message = useMessage()

const connecting = ref(false)
const cancellingReconnect = ref(false)
const reloginBusy = ref(false)
const error = ref('')
const connectedAt = ref<number | null>(null)
const duration = ref('')
let durationTimer: number | undefined

const nodes = ref<VPNNode[]>([])
const nodesError = ref('')
const nodesBusy = ref(false)
const pinging = ref(false)
let pingTimer: number | undefined
let loadSeq = 0
let pingSeq = 0

const switchingLive = computed(() => store.vpnConnected || store.vpnInFlight)
const ipDisplay = computed(() => store.vpnIP || '—')
const dnsDisplay = computed(() => store.vpnDNS || '—')
const protocolDisplay = computed(() => store.vpnProtocol || '—')
const durationDisplay = computed(() => duration.value || '—')

const pageSubtitle = computed(() => {
  if (store.vpnConnected) return `${store.vpnNodeName || '企业节点'} 已连接 · 公网代理与系统 TUN 保持运行`
  if (store.vpnInFlight) return '企业链路重连中 · 公网代理与系统 TUN 保持运行'
  return '选择企业节点并连接 CorpLink；企业流量与企业 DNS 走专用隧道'
})

function formatDuration(ms: number): string {
  const s = Math.floor(ms / 1000)
  const h = Math.floor(s / 3600)
  const m = Math.floor((s % 3600) / 60)
  const sec = s % 60
  if (h > 0) return `${h}h ${m}m ${sec}s`
  if (m > 0) return `${m}m ${sec}s`
  return `${sec}s`
}

function startDurationTimer() {
  connectedAt.value = store.vpnConnectedAt > 0 ? store.vpnConnectedAt * 1000 : Date.now()
  duration.value = formatDuration(Date.now() - connectedAt.value)
  if (durationTimer) window.clearInterval(durationTimer)
  durationTimer = window.setInterval(() => {
    if (connectedAt.value) duration.value = formatDuration(Date.now() - connectedAt.value)
  }, 1000)
}

function stopDurationTimer() {
  connectedAt.value = null
  duration.value = ''
  if (durationTimer) { window.clearInterval(durationTimer); durationTimer = undefined }
}

watch(() => store.vpnConnected, v => {
  if (v) startDurationTimer()
  else stopDurationTimer()
}, { immediate: true })

watch(() => store.vpnConnectedAt, ts => {
  if (ts > 0 && store.vpnConnected) connectedAt.value = ts * 1000
})

const powerLabel = computed(() => {
  if (store.vpnConnected) return '企业已连接'
  if (cancellingReconnect.value) return '取消中...'
  if (store.vpnInFlight) return '企业重连中...'
  if (connecting.value) return '企业连接中...'
  if (store.selectedNodeId) return '连接企业网络'
  return '企业未连接'
})

const powerState = computed(() => {
  if (store.vpnConnected) return 'on'
  if (connecting.value || store.vpnInFlight || cancellingReconnect.value) return 'working'
  return 'off'
})

watch(() => store.isAuthenticated, (v, was) => {
  if (!v) {
    loadSeq++
    nodes.value = []
    nodesError.value = ''
    error.value = ''
    stopPingTimer()
    return
  }
  error.value = ''
  if (!nodes.value.length || was === false) loadNodes()
}, { immediate: true })

function stopPingTimer() {
  pingSeq++
  pinging.value = false
  if (pingTimer) { window.clearInterval(pingTimer); pingTimer = undefined }
}

async function requestRelogin() {
  if (reloginBusy.value) return
  reloginBusy.value = true
  try {
    await api.logout()
  } catch { /* ignore; still show the login dialog */ }
  reloginBusy.value = false
  emit('relogin')
}

async function loadNodes() {
  const seq = ++loadSeq
  nodesBusy.value = true
  nodesError.value = ''
  try {
    const res = await api.listVPNNodes()
    if (seq !== loadSeq) return
    if (!res.ok) {
      nodesError.value = res.error || '获取节点失败'
      if (isSessionExpiredError(nodesError.value)) {
        nodes.value = []
        stopPingTimer()
      }
      return
    }
    nodes.value = (res.nodes || []).map(n => ({ ...n, latency_ms: -1 }))
    pingAllStreaming()
    if (!pingTimer) {
      pingTimer = window.setInterval(() => { if (!pinging.value) pingAllStreaming() }, 60000)
    }
  } catch (e) {
    if (seq !== loadSeq) return
    nodesError.value = String(e)
    if (isSessionExpiredError(nodesError.value)) {
      nodes.value = []
      stopPingTimer()
    }
  } finally {
    if (seq === loadSeq) nodesBusy.value = false
  }
}

function applyPingResult(nodeID: number, latency: number) {
  const index = nodes.value.findIndex(n => n.id === nodeID)
  if (index < 0) return
  const node = nodes.value[index]
  nodes.value[index] = { ...node, latency_ms: latency }
  if (node.id === store.selectedNodeId) store.selectedNodeLatency = latency
}

function pingAllStreaming() {
  if (!nodes.value.length) return
  const seq = ++pingSeq
  const snapshot = nodes.value.slice()
  pinging.value = true
  let done = 0
  let expiredHandled = false
  snapshot.forEach(node => {
    api.pingSingleNode(node.id).then(pr => {
      if (seq !== pingSeq) return
      if (pr.ok && pr.nodes && pr.nodes[0]) {
        applyPingResult(node.id, pr.nodes[0].latency_ms)
      } else if (!expiredHandled && pr.error && isSessionExpiredError(pr.error)) {
        expiredHandled = true
        nodesError.value = pr.error
        nodes.value = []
        stopPingTimer()
      }
    }).catch(() => {}).finally(() => {
      if (seq !== pingSeq) return
      done++
      if (done === snapshot.length) pinging.value = false
    })
  })
}

function pingNodes() {
  nodes.value = nodes.value.map(n => ({ ...n, latency_ms: -1 }))
  pingAllStreaming()
}

function selectNode(node: VPNNode) {
  emit('select-node', node)
}

function selectFastest() {
  const measured = nodes.value.filter(n => n.latency_ms > 0 && n.latency_ms < 9999)
  if (!measured.length) return
  const fastest = measured.reduce((a, b) => (a.latency_ms <= b.latency_ms ? a : b))
  selectNode(fastest)
}

function isCurrent(node: VPNNode): boolean {
  return store.selectedNodeId === node.id
}

function latencyLabel(ms: number): string {
  if (ms < 0) return '测速中'
  if (ms === 0 || ms >= 9999) return '超时'
  return `${ms} ms`
}

function latencyBars(ms: number): number {
  if (ms <= 0 || ms >= 9999) return 0
  if (ms < 60) return 4
  if (ms < 120) return 3
  if (ms < 300) return 2
  return 1
}

function latencyClass(ms: number): string {
  if (ms < 0) return 'lat-pinging'
  if (ms === 0 || ms >= 9999) return 'lat-unknown'
  if (ms < 100) return 'lat-good'
  if (ms < 300) return 'lat-ok'
  return 'lat-bad'
}

async function handlePowerClick() {
  // connected first: disconnect handles the live session, while in-flight
  // reconnect (including backoff state) can be cancelled through disconnect.
  if (store.vpnConnected) {
    await store.disconnectVPN()
  } else if (store.vpnInFlight) {
    cancellingReconnect.value = true
    error.value = ''
    try {
      await store.disconnectVPN()
    } finally {
      cancellingReconnect.value = false
    }
  } else if (store.selectedNodeId) {
    connecting.value = true
    error.value = ''
    try {
      const res = await api.connectVPN(store.selectedNodeId)
      if (res.ok) await store.refreshVPNStatus()
      else error.value = res.summary || '连接失败'
    } catch (e) {
      error.value = String(e)
    } finally {
      connecting.value = false
    }
  } else {
    message.info('请先在下方选择企业节点')
  }
}

onUnmounted(() => {
  stopDurationTimer()
  stopPingTimer()
})
</script>

<template>
  <section class="page-stack corplink-page">
    <div class="page-header">
      <div>
        <h2>CorpLink</h2>
        <p class="page-subtitle">{{ pageSubtitle }}</p>
      </div>
    </div>
    <n-alert v-if="error" type="error" :bordered="false">
      <div class="alert-with-action">
        <span>{{ error }}</span>
        <n-button v-if="isSessionExpiredError(error)" type="primary" size="small" :loading="reloginBusy" @click="requestRelogin">重新登录</n-button>
      </div>
    </n-alert>
    <div class="corplink-grid">
      <div class="card home-card">
        <div class="home-card-title"><Zap :size="15" /> 企业连接</div>
        <div class="conn-body">
          <div class="power-ring" :class="powerState">
            <button
              class="power-btn"
              :class="powerState"
              :disabled="connecting || cancellingReconnect"
              @click="handlePowerClick"
            >
              <Power :size="26" />
            </button>
          </div>
          <div class="conn-info">
            <div class="conn-action">{{ powerLabel }}</div>
            <div v-if="store.vpnConnected" class="conn-kvs">
              <div class="conn-kv"><span>IP 地址</span><strong>{{ ipDisplay }}</strong></div>
              <div class="conn-kv"><span>DNS</span><strong>{{ dnsDisplay }}</strong></div>
              <div class="conn-kv"><span>传输协议</span><strong>{{ protocolDisplay }}</strong></div>
              <div class="conn-kv"><span>在线时长</span><strong>{{ durationDisplay }}</strong></div>
            </div>
            <div v-else class="conn-hint">{{ store.selectedNodeId ? '点击按钮连接所选企业节点' : '请先在右侧选择企业节点' }}</div>
          </div>
        </div>
      </div>

      <div v-if="store.isAuthenticated" class="card home-card nodes-card">
        <div class="home-card-title nodes-card-head">
          <span class="nodes-title"><Server :size="15" /> 企业节点</span>
          <span class="nodes-head-actions">
            <n-button size="tiny" tertiary :disabled="pinging || !nodes.length" @click="selectFastest">
              <template #icon><Zap :size="13" /></template>
              选最快
            </n-button>
            <n-button size="tiny" tertiary :loading="pinging" @click="pingNodes">测速</n-button>
          </span>
        </div>
        <n-alert v-if="nodesError" type="error" :show-icon="false" class="nodes-alert">
          <div class="alert-with-action">
            <span>{{ nodesError }}</span>
            <n-button v-if="isSessionExpiredError(nodesError)" type="primary" size="small" :loading="reloginBusy" @click="requestRelogin">重新登录</n-button>
          </div>
        </n-alert>
        <div v-else-if="switchingLive" class="nodes-mode-hint">
          统一核心：切换企业节点时，系统 TUN 与公网代理保持运行
        </div>
        <n-spin :show="nodesBusy">
          <div v-if="!nodes.length && !nodesBusy && !nodesError" class="nodes-empty">暂无节点，请检查账号或网络</div>
          <div class="nodes-grid">
            <button
              v-for="node in nodes"
              :key="node.id"
              class="node-row"
              :class="{ current: isCurrent(node) }"
              @click="selectNode(node)"
            >
              <div class="node-info">
                <strong>
                  {{ node.name }}
                  <n-tag v-if="isCurrent(node)" size="tiny" type="success" class="current-tag">当前</n-tag>
                </strong>
                <span :class="['node-latency', latencyClass(node.latency_ms)]">
                  {{ latencyLabel(node.latency_ms) }}
                </span>
              </div>
              <div class="signal-bars" :class="latencyClass(node.latency_ms)">
                <span
                  v-for="bar in 4"
                  :key="bar"
                  class="bar"
                  :class="{ filled: bar <= latencyBars(node.latency_ms) }"
                />
              </div>
            </button>
          </div>
        </n-spin>
      </div>
    </div>
  </section>
</template>

<style scoped>
.corplink-page { align-content: start; }
.corplink-grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); align-items:stretch; gap:10px; }
.card {
  min-width: 0;
  background: var(--ec-panel);
  border: 1px solid var(--ec-border);
  border-radius: var(--ec-radius);
  box-shadow: var(--ec-shadow-sm);
  padding: 16px 18px;
  overflow-wrap: anywhere;
}
.home-card-title {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 14px;
  font-weight: 700;
  color: var(--ec-text-1);
  margin-bottom: 12px;
}
.home-card-title svg { color: var(--ec-primary); }
.conn-body { display:flex; align-items:center; gap:18px; }
.power-ring {
  position: relative;
  width: 88px;
  height: 88px;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.power-ring::before {
  content: "";
  position: absolute;
  inset: 0;
  border-radius: 50%;
  border: 2px dashed var(--ec-inactive);
  transition: border-color 0.3s;
  pointer-events: none;
}
.power-ring.on::before { border-color: var(--ec-primary); animation: spin 8s linear infinite; }
.power-ring.working::before { border-color: var(--ec-warning); animation: ring-pulse 1.6s ease-in-out infinite; }
@keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
@keyframes ring-pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.4; } }
.power-btn {
  position: relative;
  width: 64px;
  height: 64px;
  border-radius: 50%;
  border: none;
  background: var(--ec-inactive);
  color: white;
  cursor: pointer;
  display: flex;
  align-items: center;
  justify-content: center;
  transition: background 0.3s, box-shadow 0.3s, transform 0.1s;
}
.power-btn:active { transform: scale(0.95); }
.power-btn.on { background: var(--ec-primary); box-shadow: 0 0 20px rgba(47, 111, 237, 0.35); }
.power-btn.working { background: var(--ec-warning); }
.conn-info { min-width: 0; flex: 1; }
.conn-action { font-size: 15px; font-weight: 600; color: var(--ec-text-1); margin-bottom: 8px; }
.conn-kvs { display:grid; grid-template-columns:1fr 1fr; gap:8px 14px; }
.conn-kv { min-width: 0; }
.conn-kv span { display:block; font-size:11px; color:var(--ec-text-3); }
.conn-kv strong { display:block; font-size:13px; font-weight:600; color:var(--ec-text-1); overflow-wrap:anywhere; }
.conn-hint { font-size:13px; color:var(--ec-text-3); }
.nodes-card { display:flex; flex-direction:column; }
.nodes-card-head { justify-content:space-between; width:100%; }
.nodes-title { display:flex; align-items:center; gap:6px; }
.nodes-title svg { color:var(--ec-primary); }
.nodes-head-actions { display:flex; gap:8px; }
.nodes-alert { margin-bottom:10px; }
.alert-with-action { display:flex; align-items:center; justify-content:space-between; gap:10px; flex-wrap:wrap; }
.nodes-mode-hint { font-size:12px; color:var(--ec-text-3); margin:-4px 0 10px; }
.nodes-empty { text-align:center; color:var(--ec-text-3); font-size:13px; padding:24px 0; }
.nodes-grid { display:grid; grid-template-columns:1fr; gap:6px; max-height:360px; overflow-y:auto; }
.node-row {
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:12px;
  width:100%;
  padding:9px 12px;
  border:1px solid var(--ec-border-soft);
  border-radius:var(--ec-radius-sm);
  background:var(--ec-panel);
  cursor:pointer;
  text-align:left;
  transition:border-color 0.15s, box-shadow 0.15s;
}
.node-row:hover { border-color:var(--ec-primary); box-shadow:var(--ec-shadow-sm); }
.node-row.current { border-color:var(--ec-primary); background:var(--ec-primary-soft); }
.node-info { display:flex; flex-direction:column; gap:2px; min-width:0; }
.node-info strong {
  font-size:13px;
  display:flex;
  align-items:center;
  gap:6px;
  overflow:hidden;
  text-overflow:ellipsis;
  white-space:nowrap;
}
.current-tag { flex-shrink:0; }
.node-latency { font-size:12px; font-weight:500; }
.signal-bars { display:flex; align-items:flex-end; gap:2px; height:14px; flex-shrink:0; }
.signal-bars .bar { width:3px; border-radius:1px; background:var(--ec-border); }
.signal-bars .bar:nth-child(1) { height:4px; }
.signal-bars .bar:nth-child(2) { height:7px; }
.signal-bars .bar:nth-child(3) { height:10px; }
.signal-bars .bar:nth-child(4) { height:13px; }
.signal-bars.lat-good .bar.filled { background:var(--ec-success); }
.signal-bars.lat-ok .bar.filled { background:var(--ec-warning); }
.signal-bars.lat-bad .bar.filled { background:var(--ec-danger); }
.lat-good { color:var(--ec-success); }
.lat-ok { color:var(--ec-warning); }
.lat-bad { color:var(--ec-danger); }
.lat-unknown { color:var(--ec-text-3); }
.lat-pinging { color:var(--ec-text-3); font-style:italic; }
@media (max-width: 900px) {
  .corplink-grid { grid-template-columns:minmax(0,1fr); }
}
</style>
