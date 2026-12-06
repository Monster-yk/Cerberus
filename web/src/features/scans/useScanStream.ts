import { useEffect, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import type { ScanProgress } from '@/api/client'

const terminal = new Set(['succeeded', 'failed', 'cancelled'])

/**
 * useScanStream follows a scan over Server-Sent Events. EventSource
 * reconnects by itself after network errors; the effect closes it on
 * unmount or when the scan finishes, so navigating away leaks nothing.
 */
export function useScanStream(scanId: string | undefined, enabled: boolean) {
  const [progress, setProgress] = useState<ScanProgress | null>(null)
  const [connected, setConnected] = useState(false)
  const qc = useQueryClient()

  useEffect(() => {
    if (!scanId || !enabled) return
    const es = new EventSource(`/v1/scans/${scanId}/stream`, { withCredentials: true })
    es.onopen = () => setConnected(true)
    es.onerror = () => setConnected(false)
    es.addEventListener('scan', (ev) => {
      const p = JSON.parse((ev as MessageEvent<string>).data) as ScanProgress
      setProgress(p)
      if (terminal.has(p.status)) {
        es.close()
        setConnected(false)
        void qc.invalidateQueries({ queryKey: ['scans'] })
        void qc.invalidateQueries({ queryKey: ['findings'] })
      }
    })
    return () => es.close()
  }, [scanId, enabled, qc])

  return { progress, connected }
}
