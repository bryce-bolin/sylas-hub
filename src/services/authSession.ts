let inMemoryCsrfToken: string | null = null

export const AUTHENTICATION_REQUIRED_EVENT = 'sylas:authentication-required'

function readCookie(name: string) {
  const encodedName = `${encodeURIComponent(name)}=`
  const match = document.cookie
    .split(';')
    .map((part) => part.trim())
    .find((part) => part.startsWith(encodedName))
  if (!match) return null
  try {
    return decodeURIComponent(match.slice(encodedName.length))
  } catch {
    return match.slice(encodedName.length)
  }
}

export function rememberCsrfToken(token: string) {
  inMemoryCsrfToken = token
}

export function forgetAuthSession() {
  inMemoryCsrfToken = null
}

export function currentCsrfToken() {
  return inMemoryCsrfToken ?? readCookie('sylas_csrf')
}

export function hasCsrfToken() {
  return currentCsrfToken() !== null
}

export function notifyAuthenticationRequired() {
  window.dispatchEvent(new Event(AUTHENTICATION_REQUIRED_EVENT))
}
