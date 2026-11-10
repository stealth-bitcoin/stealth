// The API's `error` object ({ code, message }) of a refused request, or null.
const apiErrorOf = async (res) => {
  try {
    return (await res.json())?.error ?? null
  } catch {
    return null
  }
}

export const startScan = async (body) => {
  const res = await fetch('/api/wallet/scans', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (!res.ok) {
    const error = new Error(`Failed to start scan (HTTP ${res.status})`)
    error.apiError = await apiErrorOf(res)
    throw error
  }
  const { scan_id: scanId } = await res.json()
  return scanId
}

export const getScan = async (id) => {
  const res = await fetch(`/api/wallet/scans/${id}`)
  if (!res.ok) throw new Error(`Failed to fetch scan status (HTTP ${res.status})`)
  return res.json()
}

export const cancelScan = async (id) => {
  const res = await fetch(`/api/wallet/scans/${id}`, { method: 'DELETE' })
  if (!res.ok) throw new Error(`Failed to cancel scan (HTTP ${res.status})`)
}
