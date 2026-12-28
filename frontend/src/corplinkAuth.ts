// Detects CorpLink backend session-expiry errors returned by list/connect APIs.
// Matches internal/corplink.ErrSessionExpired ("session expired") and its known
// envelope codes (101, 10220002) or localized message.
export function isSessionExpiredError(text: string): boolean {
  return /session expired|登录已过期|\(101\)|10220002/i.test(text)
}
