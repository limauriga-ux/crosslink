import { Browser } from '@wailsio/runtime'
import { api } from './api/client'
import type { OpenVPNChallengeResult, OpenVPNStatusResult } from './types'

const storageKey = 'crosslink.openvpn.login'

export interface OpenVPNLogin {
  username: string
  password: string
}

export function loadOpenVPNLogin(): OpenVPNLogin | null {
  try {
    const raw = localStorage.getItem(storageKey)
    if (!raw) return null
    const parsed = JSON.parse(raw) as Partial<OpenVPNLogin>
    if (!parsed.username || !parsed.password) return null
    return { username: parsed.username, password: parsed.password }
  } catch {
    return null
  }
}

export function saveOpenVPNLogin(login: OpenVPNLogin): void {
  localStorage.setItem(storageKey, JSON.stringify({
    username: login.username,
    password: login.password,
  }))
}

export function clearOpenVPNLogin(): void {
  localStorage.removeItem(storageKey)
}

export function openVPNWebAuthURL(challenge: OpenVPNChallengeResult | null | undefined): string {
  if (!challenge || challenge.kind !== 'open-url' || challenge.url_allowed !== true) return ''
  const raw = challenge.url?.trim() || ''
  if (!raw) return ''
  const deadline = challenge.deadline ?? 0
  if (deadline > 0 && deadline <= Date.now() / 1000) return ''
  try {
    const parsed = new URL(raw)
    return parsed.protocol === 'https:' ? parsed.toString() : ''
  } catch {
    return ''
  }
}

export async function openOpenVPNWebAuth(status: OpenVPNStatusResult): Promise<void> {
  const challenge = status.challenge
  const url = openVPNWebAuthURL(challenge)
  if (!challenge || !url) {
    throw new Error('当前没有可打开的网页认证')
  }
  const prepared = await api.prepareOpenVPNChallenge(challenge.id)
  if (!prepared.ok) {
    throw new Error(prepared.summary || prepared.details || '准备网页认证失败')
  }
  await Browser.OpenURL(url)
}
