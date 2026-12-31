// Wi-Fi QR fields use backslash escaping, not URL encoding.
export function wifiPayload(ssid: string, password: string): string {
  const escape = (value: string) => value.replace(/[\\;,:"]/g, '\\$&')
  return 'WIFI:T:WPA;S:' + escape(ssid) + ';P:' + escape(password) + ';;'
}
