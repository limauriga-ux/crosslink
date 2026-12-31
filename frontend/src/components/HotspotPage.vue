<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { BriefcaseBusiness, Eye, EyeOff, Globe2, QrCode, RefreshCw, Save, Server, Trash2, Wifi } from '@lucide/vue'
import { useDialog, useMessage } from 'naive-ui'
import QRCode from 'qrcode'
import { api } from '../api/client'
import { wifiPayload } from '../hotspot'
import { useAppStore } from '../stores/app'
import type { HotspotStatus } from '../types'

const store = useAppStore()
const dialog = useDialog()
const message = useMessage()
const status = ref<HotspotStatus>()
const busy = ref(false)
const error = ref('')
const draftName = ref('')
const draftPassword = ref('')
const savedName = ref('')
const settingsBusy = ref(true)
const settingsFailed = ref(false)
const reusePassword = computed(() => !!savedName.value && draftPassword.value === '')
const savedLabel = computed(() => {
  if (!savedName.value) return '未保存'
  if (active.value) return '已保存：' + savedName.value
  return draftName.value === savedName.value && reusePassword.value ? '已加密保存' : '修改未保存'
})
const utf8 = new TextEncoder()
const nameBytes = computed(() => utf8.encode(draftName.value).length)
const invalidName = computed(() => draftName.value !== '' && (
  nameBytes.value > 32 || !draftName.value.trim() || /\p{Cc}/u.test(draftName.value)
))
const invalidPassword = computed(() => draftPassword.value !== '' && (
  !draftPassword.value.trim() || !/^[ -~]{8,63}$/.test(draftPassword.value)
))
const password = ref('')
const qr = ref('')
let timer: number | undefined
let disposed = false
let revealGeneration = 0
const active = computed(() => status.value?.state === 'on')
const restoring = computed(() => status.value?.state === 'restarting')
const changing = computed(() => ['starting', 'stopping', 'restarting'].includes(status.value?.state ?? ''))
const source = computed(() => store.vpnDiagnostics)
const ready = computed(() => source.value?.core_running && source.value.tun_enabled &&
  source.value.system_tun_interface && !source.value.public_route_conflicts?.length)
const stateLabel = computed(() => {
  if (!status.value) return error.value ? '检测失败' : '正在检测…'
  switch (status.value.state) {
    case 'on': return '共享中'
    case 'starting': return '正在开启…'
    case 'restarting': return '正在恢复共享…'
    case 'stopping': return '正在关闭…'
    case 'ready': return ready.value ? '可以开启' : '等待 TUN'
    default: return '未开启'
  }
})
const links = computed(() => {
  const vpn = source.value
  const ovpn = store.openVPNStatus
  return [
    { name: '公网代理', icon: Globe2, on: vpn?.public_proxy_enabled, label: !vpn?.ok ? '未知' : !vpn.public_proxy_switch ? '直连' : vpn.public_proxy_enabled ? '已启用' : '不可用' },
    { name: 'CorpLink', icon: Server, on: store.vpnConnected, label: !vpn?.ok ? '未知' : store.vpnConnected ? '已连接' : store.vpnInFlight ? '重连中' : '未连接' },
    { name: 'OpenVPN', icon: BriefcaseBusiness, on: ovpn?.state === 'connected', label: !ovpn?.ok ? '未知' : ovpn.state === 'connected' ? '已连接' : ovpn.state === 'auth-pending' ? '等待认证' : ovpn.state === 'connecting' ? '连接中' : '未连接' },
  ]
})
const issues: Record<string, string> = {
  SavedKeyUnavailable: '无法读取已保存的密码，请重新设置。',
  InvalidCredentials: 'Windows 未能应用热点名称或密码，请重新设置。',
  InvalidSSID: '名称最多 32 字节，不能全为空白或包含控制字符。',
  InvalidPassword: '密码需为 8 至 63 个可打印 ASCII 字符，不能全为空格。',
  Unsupported: '临时热点需要 Windows 11 24H2 或更高版本。',
  NoTunnel: 'CrossLink TUN 未运行。请先开启系统 TUN。',
  RouteConflict: '存在其他全局路由或网卡配置不一致，无法确认共享出口。',
  NoProfile: 'Windows 未识别到 CrossLink 网络连接，请在 TUN 就绪后重新检测。',
  AlreadyOn: 'Windows 移动热点已开启或正在切换。请先在系统设置中关闭现有热点。',
  WifiUnavailable: '无线网卡不支持当前热点模式，或 Wi-Fi 已关闭。',
  WiFiDeviceOff: '请先打开电脑的 Wi-Fi。',
  DisabledByGroupPolicy: '系统策略禁止共享此网络。',
  TunnelChanged: '共享网卡已变化。请检查当前网络后重新开启热点。',
  StopFailed: '未能确认热点已关闭，请立即检查 Windows 移动热点设置。',
  Interrupted: '热点会话意外中断，请检查 Windows 移动热点设置。',
  Timeout: '系统响应超时，请检查 Windows 移动热点设置。',
}
async function loadSettings() {
  try {
    const saved = await api.getHotspotSettings()
    savedName.value = saved.ssid
    draftName.value = saved.ssid
  } catch {
    settingsFailed.value = true
  } finally {
    settingsBusy.value = false
  }
}
async function saveSettings() {
  settingsBusy.value = true
  try {
    const saved = active.value
      ? await api.saveCurrentHotspotSettings()
      : await api.saveHotspotSettings(draftName.value, draftPassword.value, reusePassword.value)
    savedName.value = saved.ssid
    draftName.value = saved.ssid
    draftPassword.value = ''
    settingsFailed.value = false
    message.success('热点名称和密码已加密保存')
  } catch {
    message.error('保存失败，请检查 Windows 用户和文件权限')
  } finally {
    settingsBusy.value = false
  }
}
async function clearSettings() {
  settingsBusy.value = true
  try {
    await api.clearHotspotSettings()
    savedName.value = ''
    draftName.value = ''
    draftPassword.value = ''
    settingsFailed.value = false
    message.success(active.value ? '已清除保存记录，本次共享不变' : '已清除保存记录')
  } catch {
    message.error('无法清除热点设置')
  } finally {
    settingsBusy.value = false
  }
}
function conceal() {
  revealGeneration++
  password.value = ''
  qr.value = ''
}
function schedule() {
  if (!disposed && (active.value || changing.value)) {
    timer = window.setTimeout(() => update(api.getHotspotStatus), 2000)
  }
}
async function update(request: () => Promise<HotspotStatus>) {
  window.clearTimeout(timer)
  busy.value = true
  try {
    const next = await request()
    if (disposed) return
    if (next.state !== 'on' || next.ssid !== status.value?.ssid) conceal()
    if (next.state === 'on') draftPassword.value = ''
    if (next.state === 'off' && (active.value || status.value?.state === 'stopping')) draftName.value = savedName.value
    status.value = next
    if (next.state === 'off' && !next.error && request !== api.checkHotspot) {
      status.value = await api.checkHotspot()
      error.value = status.value.error ? issues[status.value.error] ?? '请检查 Windows 移动热点设置。' : ''
      return
    }
    error.value = next.error ? issues[next.error] ?? 'Windows 无法共享当前网络：' + next.error : ''
  } catch {
    conceal()
    error.value = '无法获取热点状态，请重新检测或在 Windows 设置中确认。'
  } finally {
    busy.value = false
    schedule()
  }
}
function toggle(enabled: boolean) {
  if (!enabled) {
    conceal()
    void update(api.stopHotspot)
    return
  }
  dialog.warning({
    title: '开启热点共享？',
    content: '接入设备可能访问本机已连接的企业网络，包括之后开启的链路。请确认公司允许共享，并只向受信任的设备提供密码。',
    positiveText: '确认开启', negativeText: '取消',
    onPositiveClick: () => update(() => api.startHotspot(draftName.value, draftPassword.value, reusePassword.value)),
  })
}
async function reveal(kind: 'password' | 'qr') {
  const hide = kind === 'password' ? password.value : qr.value
  conceal()
  const generation = revealGeneration
  const name = status.value?.ssid
  if (hide || !name || !active.value) return
  try {
    const key = await api.getHotspotPassword(name)
    if (!key) throw new Error()
    const image = kind === 'qr' ? await QRCode.toDataURL(wifiPayload(name, key), { width: 192, margin: 3 }) : ''
    if (generation !== revealGeneration) return
    if (image) qr.value = image
    else password.value = key
  } catch { message.error('无法读取当前热点的连接信息') }
}
onMounted(() => {
  window.addEventListener('blur', conceal)
  void loadSettings()
  void update(api.checkHotspot)
})
onUnmounted(() => {
  disposed = true
  draftPassword.value = ''
  window.removeEventListener('blur', conceal)
  window.clearTimeout(timer)
  conceal()
})
</script>

<template>
  <div class="page-stack sharing">
    <header class="page-header">
      <h2>热点共享</h2>
      <n-button size="small" :disabled="busy || changing" @click="update(api.checkHotspot)">
        <template #icon><RefreshCw :size="15" /></template>重新检测
      </n-button>
    </header>
    <section class="panel">
      <div class="line heading">
        <Wifi :size="22" :class="{ enabled: active }" />
        <div class="title"><strong>Wi-Fi 热点</strong><span :class="{ enabled: active }">{{ stateLabel }}</span></div>
        <n-switch aria-label="共享 CrossLink 网络" :value="active || restoring" :loading="(changing && !restoring) || (!status && busy)"
          :disabled="busy || settingsBusy || (!active && !restoring && (!ready || status?.state !== 'ready' || invalidName || invalidPassword))" @update:value="toggle" />
      </div>
      <n-alert v-if="error" type="warning" :show-icon="false">{{ error }}</n-alert>
      <n-alert v-if="settingsFailed" type="warning" :show-icon="false">无法解密已保存的热点。请重新保存或清除记录。</n-alert>
      <div class="line"><span>共享出口</span><strong>{{ status?.interface || source?.system_tun_interface || '不可用' }}</strong></div>
      <div class="line"><span>接入设备</span><strong>{{ status?.limit ? (status.clients + ' / ' + status.limit) : '—' }}</strong></div>
      <template v-if="active">
        <div class="line"><span>网络名称</span><strong class="selectable">{{ status?.ssid }}</strong></div>
        <div class="line"><span>热点密码</span>
          <div class="actions">
            <code class="selectable">{{ password || '••••••••••••' }}</code>
            <n-button quaternary circle size="small" :title="password ? '隐藏密码' : '显示密码'" :aria-label="password ? '隐藏密码' : '显示密码'" @click="reveal('password')">
              <template #icon><component :is="password ? EyeOff : Eye" :size="16" /></template>
            </n-button>
            <n-button size="small" @click="reveal('qr')"><template #icon><QrCode :size="16" /></template>{{ qr ? '收起二维码' : '扫码连接' }}</n-button>
          </div>
        </div>
        <img v-if="qr" :src="qr" width="192" height="192" alt="当前 Wi-Fi 热点的接入二维码" />
      </template>
      <div v-else-if="!changing" class="credentials">
        <div>
          <label for="hotspot-name">网络名称 <span :class="{ invalid: invalidName }">{{ nameBytes }} / 32 字节</span></label>
          <n-input v-model:value="draftName" :disabled="settingsBusy" :input-props="{ id: 'hotspot-name' }" autocomplete="off" clearable
            placeholder="留空随机生成" :status="invalidName ? 'error' : undefined" />
          <small v-if="invalidName" class="invalid" role="alert">{{ issues.InvalidSSID }}</small>
        </div>
        <div>
          <label for="hotspot-key">热点密码 <span>8 至 63 位</span></label>
          <n-input v-model:value="draftPassword" :input-props="{ id: 'hotspot-key' }" type="password" autocomplete="new-password"
            show-password-on="mousedown" :disabled="settingsBusy" :placeholder="savedName ? '已保存，留空沿用' : '留空随机生成'" :status="invalidPassword ? 'error' : undefined" />
          <small v-if="invalidPassword" class="invalid" role="alert">{{ issues.InvalidPassword }}</small>
        </div>
      </div>
      <div v-if="!changing" class="line">
        <span class="saved-label">WPA2 · {{ savedLabel }}</span>
        <div class="actions">
          <n-button v-if="savedName || settingsFailed" size="small" quaternary :disabled="settingsBusy" @click="clearSettings">
            <template #icon><Trash2 :size="15" /></template>清除
          </n-button>
          <n-button size="small" type="primary" secondary :loading="settingsBusy"
            :disabled="settingsBusy || (!active && (invalidName || invalidPassword || (!draftName && !draftPassword)))" @click="saveSettings">
            <template #icon><Save :size="15" /></template>{{ active ? '保存当前热点' : '保存到本机' }}
          </n-button>
        </div>
      </div>
    </section>
    <section class="routes">
      <h3>当前网络</h3>
      <div v-for="item in links" :key="item.name" class="line">
        <component :is="item.icon" :size="17" /><span>{{ item.name }}</span>
        <strong :class="{ enabled: item.on }">{{ item.label }}</strong>
      </div>
    </section>
  </div>
</template>

<style scoped>
.sharing { align-content: start; min-width: 0; }
.line, .actions, .title { display: flex; align-items: center; gap: 10px; }
.line { min-height: 45px; padding: 8px 0; border-bottom: 1px solid var(--ec-border-soft); font-size: 13px; color: var(--ec-text-2); flex-wrap: wrap; }
.line > :last-child { margin-left: auto; }
.line strong { font-weight: 600; color: var(--ec-text-1); overflow-wrap: anywhere; }
.heading { padding: 0 0 14px; }
.heading strong, h3 { font-size: 15px; }
.line .enabled { color: var(--ec-success); }
.actions { flex-wrap: wrap; justify-content: flex-end; }
.credentials { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 235px), 1fr)); gap: 16px; padding: 16px 0; border-bottom: 1px solid var(--ec-border-soft); }
.credentials > div { min-width: 0; }
.credentials label { display: flex; justify-content: space-between; align-items: baseline; gap: 6px; margin-bottom: 6px; font-size: 13px; color: var(--ec-text-2); }
.credentials label span, .credentials small { font-size: 12px; }
.credentials small { display: block; margin-top: 6px; }
.invalid { color: var(--ec-danger); }
.saved-label { overflow-wrap: anywhere; }
.selectable { user-select: text; white-space: pre-wrap; overflow-wrap: anywhere; }
code { font-size: 14px; }
img { display: block; margin: 12px auto 0; }
.panel .line:last-child { border: 0; padding-bottom: 0; }
.routes { padding: 0 4px; }
h3 { margin: 4px 0; }
.routes .line:last-child { border: 0; }
@media (max-width: 760px) { .sharing { padding: 18px 16px; } }
</style>
