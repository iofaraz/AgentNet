import { useEffect, useMemo, useState } from 'react'
import {
  Activity, ArrowUpRight, ChevronRight, CircleCheck, CircleX, Cpu, Gauge,
  HardDrive, LayoutDashboard, ListChecks, Network, RefreshCw, Router,
  Search, Settings as SettingsIcon, ShieldCheck, Square, Wifi
} from 'lucide-react'
import './App.css'

const API = 'http://localhost:8000'

type Device = {
  ip: string; name: string; type: string; connection: string; mac?: string | null
  online: boolean; response_ms?: number | null; last_seen?: string | null
  expected: boolean; demo: boolean
}
type Diagnostic = { name: string; status: 'passed' | 'failed' | 'warning'; result: string; explanation: string; action: string }
type ExpectedDevice = { id?: string; name: string; ip: string; type: string; connection: string; required: boolean }
type EventItem = { id: string; timestamp: string; type: string; message: string; severity: string }
type Settings = { gateway: string; subnet: string; scan_interval: number; demo_mode: boolean; monitoring: boolean; discovery_range: string }

const pages = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'devices', label: 'Devices', icon: HardDrive },
  { id: 'diagnostics', label: 'Diagnostics', icon: ShieldCheck },
  { id: 'setup', label: 'Lab Setup', icon: ListChecks },
  { id: 'settings', label: 'Settings', icon: SettingsIcon },
] as const

const checklistSeed = [
  ['router-power', 'Router powered on', 'Network'],
  ['wifi-config', 'Dedicated AgentNet Wi-Fi configured', 'Network'],
  ['dhcp', 'DHCP enabled', 'Network'],
  ['router-switch', 'Router LAN connected to switch', 'Network'],
  ['pc-switch', 'PC connected to switch', 'Network'],
  ['pi-ethernet', 'Raspberry Pi connected via Ethernet', 'Network'],
  ['esp-wifi', 'ESP32 connected to 2.4 GHz Wi-Fi', 'Network'],
  ['gateway-detected', 'Gateway detected', 'Devices'],
  ['pc-config', 'PC network configuration verified', 'Devices'],
  ['pi-reachable', 'Raspberry Pi reachable', 'Devices'],
  ['esp-reachable', 'ESP32 reachable', 'Devices'],
  ['ip-addresses', 'Correct IP addresses verified', 'Devices'],
  ['pc-gateway', 'PC can reach gateway', 'Diagnostics'],
  ['pc-pi', 'PC can reach Raspberry Pi', 'Diagnostics'],
  ['pc-esp', 'PC can reach ESP32', 'Diagnostics'],
  ['cross-connect', 'Pi and ESP32 network connectivity verified', 'Diagnostics'],
  ['ip-conflict', 'No obvious IP conflicts', 'Diagnostics'],
  ['monitoring', 'Monitoring functioning', 'Diagnostics'],
]

async function api<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(`${API}${path}`, {
    ...options,
    headers: { 'Content-Type': 'application/json', ...(options?.headers || {}) },
  })
  if (!response.ok) {
    const body = await response.json().catch(() => ({ detail: 'Request failed' }))
    throw new Error(body.detail || 'Request failed')
  }
  return response.json()
}

function App() {
  const [page, setPage] = useState<(typeof pages)[number]['id']>('overview')
  const [devices, setDevices] = useState<Device[]>([])
  const [expected, setExpected] = useState<ExpectedDevice[]>([])
  const [events, setEvents] = useState<EventItem[]>([])
  const [settings, setSettings] = useState<Settings | null>(null)
  const [network, setNetwork] = useState<Record<string, string>>({})
  const [diagnostics, setDiagnostics] = useState<Diagnostic[]>([])
  const [checklist, setChecklist] = useState<Record<string, string>>({})
  const [selected, setSelected] = useState<Device | null>(null)
  const [search, setSearch] = useState('')
  const [filter, setFilter] = useState('All')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [lastScan, setLastScan] = useState<string | null>(null)

  const refresh = async () => {
    setLoading(true)
    setError('')
    try {
      const [deviceData, networkData, expectedData, eventData, settingsData] = await Promise.all([
        api<{ devices: Device[]; last_scan: string | null }>('/api/devices'),
        api<Record<string, string>>('/api/network'),
        api<{ devices: ExpectedDevice[] }>('/api/expected-devices'),
        api<{ events: EventItem[] }>('/api/events'),
        api<Settings>('/api/network'),
      ])
      setDevices(deviceData.devices)
      setLastScan(deviceData.last_scan)
      setNetwork(networkData)
      setExpected(expectedData.devices)
      setEvents(eventData.events)
      setSettings(settingsData)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Backend unavailable')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    refresh()
    const interval = window.setInterval(refresh, 10000)
    return () => window.clearInterval(interval)
  }, [])

  useEffect(() => {
    api<{ items: { id: string; status: string }[] }>('/api/checklist')
      .then(data => setChecklist(Object.fromEntries(data.items.map(item => [item.id, item.status]))))
      .catch(() => {})
  }, [])

  const scan = async () => {
    setLoading(true)
    try {
      await api('/api/scan', { method: 'POST' })
      await refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan failed')
      setLoading(false)
    }
  }

  const toggleMonitoring = async () => {
    if (!settings) return
    await api(settings.monitoring ? '/api/monitor/stop' : '/api/monitor/start', { method: 'POST' })
    await refresh()
  }

  const runDiagnostics = async () => {
    setLoading(true)
    setError('')
    try {
      const data = await api<{ results: Diagnostic[] }>('/api/diagnostics', { method: 'POST' })
      setDiagnostics(data.results)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Diagnostics failed')
    } finally {
      setLoading(false)
    }
  }

  const saveDemoMode = async (demo: boolean) => {
    if (!settings) return
    try {
      const saved = await api<Settings>('/api/settings', { method: 'PUT', body: JSON.stringify({ ...settings, demo_mode: demo }) })
      setSettings(saved)
      await refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save settings')
    }
  }

  const onlineCount = devices.filter(device => device.online).length
  const required = devices.filter(device => device.expected)
  const health = required.length ? Math.round((required.filter(device => device.online).length / required.length) * 100) : 0
  const filteredDevices = useMemo(() => devices.filter(device => {
    const matchesSearch = `${device.name} ${device.ip} ${device.type}`.toLowerCase().includes(search.toLowerCase())
    const matchesFilter = filter === 'All' || (filter === 'Online' && device.online) || (filter === 'Offline' && !device.online) || (filter === 'Expected' && device.expected)
    return matchesSearch && matchesFilter
  }), [devices, search, filter])

  const checklistStatus = (id: string) => checklist[id] || 'not_tested'
  const updateChecklist = async (id: string, status: string) => {
    const next = { ...checklist, [id]: status }
    setChecklist(next)
    await api('/api/checklist', { method: 'PUT', body: JSON.stringify(Object.entries(next).map(([itemId, itemStatus]) => ({ id: itemId, status: itemStatus }))) })
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand"><div className="brand-mark"><Network size={21} /></div><span>AgentNet</span></div>
        <nav>
          {pages.map(item => (
            <button key={item.id} className={page === item.id ? 'nav-active' : ''} onClick={() => setPage(item.id)}>
              <item.icon size={18} /><span>{item.label}</span>
            </button>
          ))}
        </nav>
        <div className="sidebar-status">
          <div className={settings?.demo_mode ? 'status-dot amber' : 'status-dot'} />
          <div><strong>{settings?.demo_mode ? 'Demo mode' : 'Real network'}</strong><small>{settings?.monitoring ? 'Monitoring active' : 'Monitoring paused'}</small></div>
        </div>
      </aside>

      <main>
        <header className="topbar">
          <div><p className="eyebrow">LAB ENVIRONMENT</p><h1>AgentNet Lab Monitor</h1></div>
          <div className="header-actions">
            <div className="backend-status"><span className={error ? 'status-dot red' : 'status-dot'} />{error ? 'Backend unavailable' : 'Backend connected'}</div>
            {settings?.demo_mode && <button className="demo-badge" onClick={() => setPage('settings')}>SIMULATED DATA</button>}
            <button className="button secondary" onClick={toggleMonitoring}>
              {settings?.monitoring ? <Square size={15} /> : <Activity size={15} />}
              {settings?.monitoring ? 'Stop' : 'Start'}
            </button>
            <button className="button primary" onClick={scan} disabled={loading}><RefreshCw size={15} className={loading ? 'spin' : ''} /> Scan Now</button>
          </div>
        </header>

        {error && <div className="error-banner"><CircleX size={18} /><span>{error}</span><button onClick={refresh}>Retry</button></div>}

        {page === 'overview' && (
          <div className="page">
            <div className="scan-line"><span><span className={settings?.monitoring ? 'status-dot' : 'status-dot amber'} />{settings?.monitoring ? 'Monitoring active' : 'Monitoring paused'}</span><span>Last scan: {lastScan ? new Date(lastScan).toLocaleTimeString() : 'Not run'}</span></div>
            <div className="stat-grid">
              <StatCard label="Discovered devices" value={devices.length} icon={<HardDrive />} />
              <StatCard label="Online devices" value={onlineCount} icon={<Activity />} tone="green" />
              <StatCard label="Offline expected" value={required.filter(d => !d.online).length} icon={<CircleX />} tone="red" />
              <StatCard label="Gateway status" value={devices.find(d => d.ip === network.gateway)?.online ? 'Online' : 'Unknown'} icon={<Router />} tone={devices.find(d => d.ip === network.gateway)?.online ? 'green' : 'amber'} />
              <StatCard label="Network health" value={`${health}%`} icon={<Gauge />} tone={health >= 80 ? 'green' : 'amber'} />
            </div>
            <div className="overview-grid">
              <section className="panel topology-panel"><PanelTitle title="Network topology" subtitle="Inferred logical connections" />
                <Topology devices={devices} network={network} />
              </section>
              <section className="panel activity-panel"><PanelTitle title="Activity log" subtitle="Latest network events" />
                <div className="event-list">{events.slice(0, 8).map(event => <div className="event-row" key={event.id}><span className={`event-icon ${event.severity}`}><Activity size={14} /></span><div><strong>{event.message}</strong><small>{new Date(event.timestamp).toLocaleString()}</small></div></div>)}</div>
              </section>
            </div>
            <section className="panel"><PanelTitle title="Devices" subtitle={`${filteredDevices.length} results`} />
              <DeviceTable devices={devices.slice(0, 8)} onSelect={setSelected} />
            </section>
          </div>
        )}

        {page === 'devices' && (
          <div className="page">
            <div className="page-heading"><div><p className="eyebrow">INVENTORY</p><h2>Discovered devices</h2></div></div>
            <section className="panel">
              <div className="table-toolbar"><div className="search"><Search size={16} /><input value={search} onChange={e => setSearch(e.target.value)} placeholder="Search name, IP, or type" /></div><select value={filter} onChange={e => setFilter(e.target.value)}><option>All</option><option>Online</option><option>Offline</option><option>Expected</option></select></div>
              <DeviceTable devices={filteredDevices} onSelect={setSelected} />
            </section>
          </div>
        )}

        {page === 'diagnostics' && (
          <div className="page">
            <div className="page-heading"><div><p className="eyebrow">NETWORK TESTS</p><h2>Diagnostics</h2></div><button className="button primary" onClick={runDiagnostics} disabled={loading}><RefreshCw size={15} /> Run Diagnostics</button></div>
            <section className="panel">
              {diagnostics.length === 0 ? <EmptyState icon={<ShieldCheck />} title="No diagnostics run yet" text="Run the full network diagnostic suite." /> :
                <div className="diagnostic-list">{diagnostics.map(test => <div className="diagnostic-row" key={test.name}><span className={`test-status ${test.status}`}>{test.status === 'passed' ? <CircleCheck size={18} /> : test.status === 'failed' ? <CircleX size={18} /> : <Activity size={18} />}</span><div className="test-main"><strong>{test.name}</strong><small>{test.explanation}</small></div><div className="test-result"><strong>{test.result}</strong>{test.action !== 'No action required.' && <small>{test.action}</small>}</div></div>)}</div>}
            </section>
          </div>
        )}

        {page === 'setup' && (
          <div className="page">
            <div className="page-heading"><div><p className="eyebrow">INSTALLATION</p><h2>Lab Setup checklist</h2></div><span className="progress-label">{Object.values(checklist).filter(v => v === 'passed').length}/{checklistSeed.length} complete</span></div>
            {['Network', 'Devices', 'Diagnostics'].map(category => <section className="panel setup-section" key={category}><h3>{category}</h3>{checklistSeed.filter(([, , group]) => group === category).map(([id, label]) => <div className="check-row" key={id}><div className={`check-box ${checklistStatus(id)}`}>{checklistStatus(id) === 'passed' && <CircleCheck size={18} />}</div><span>{label}</span><select value={checklistStatus(id)} onChange={e => updateChecklist(id, e.target.value)}><option value="not_tested">Not tested</option><option value="pending">Pending</option><option value="passed">Passed</option><option value="failed">Failed</option></select></div>)}</section>)}
          </div>
        )}

        {page === 'settings' && (
          <div className="page">
            <div className="page-heading"><div><p className="eyebrow">CONFIGURATION</p><h2>Settings</h2></div></div>
            {settings && <SettingsView settings={settings} expected={expected} setSettings={setSettings} setExpected={setExpected} setError={setError} saveDemoMode={saveDemoMode} />}
          </div>
        )}
      </main>

      {selected && <aside className="detail-drawer"><button className="drawer-close" onClick={() => setSelected(null)}>×</button><div className={`device-icon ${selected.online ? 'online' : ''}`}><Cpu size={24} /></div><h2>{selected.name}</h2><span className={`badge ${selected.online ? 'green' : 'red'}`}>{selected.online ? 'Online' : 'Offline'}</span><dl><dt>IP address</dt><dd>{selected.ip}</dd><dt>MAC address</dt><dd>{selected.mac || 'Not available'}</dd><dt>Device type</dt><dd>{selected.type}</dd><dt>Connection</dt><dd>{selected.connection}</dd><dt>Response time</dt><dd>{selected.response_ms != null ? `${selected.response_ms} ms` : 'No response'}</dd><dt>Last seen</dt><dd>{selected.last_seen ? new Date(selected.last_seen).toLocaleString() : 'Never'}</dd></dl></aside>}
    </div>
  )
}

function StatCard({ label, value, icon, tone = '' }: { label: string; value: string | number; icon: React.ReactNode; tone?: string }) {
  return <div className="stat-card"><div className={`stat-icon ${tone}`}>{icon}</div><div><span>{label}</span><strong>{value}</strong></div></div>
}
function PanelTitle({ title, subtitle }: { title: string; subtitle: string }) { return <div className="panel-title"><div><h3>{title}</h3><p>{subtitle}</p></div><ArrowUpRight size={16} /></div> }

function DeviceTable({ devices, onSelect }: { devices: Device[]; onSelect: (device: Device) => void }) {
  return <div className="table-wrap"><table><thead><tr><th>Device</th><th>IP address</th><th>Type</th><th>Connection</th><th>Status</th><th>Response</th><th></th></tr></thead><tbody>
    {devices.map(device => <tr key={device.ip} onClick={() => onSelect(device)}><td><div className="device-cell"><span className={`mini-device ${device.online ? 'online' : ''}`}><Cpu size={15} /></span><div><strong>{device.name}</strong><small>{device.mac || 'MAC unavailable'}</small></div></div></td><td><code>{device.ip}</code></td><td>{device.type}</td><td>{device.connection === 'Wi-Fi' ? <><Wifi size={14} /> Wi-Fi</> : <><Network size={14} /> {device.connection}</>}</td><td><span className={`badge ${device.online ? 'green' : 'red'}`}>{device.online ? 'Online' : 'Offline'}</span></td><td>{device.response_ms != null ? `${device.response_ms} ms` : '—'}</td><td><ChevronRight size={16} /></td></tr>)}
  </tbody></table>{devices.length === 0 && <div className="table-empty">No devices match this view.</div>}</div>
}

function Topology({ devices, network }: { devices: Device[]; network: Record<string, string> }) {
  const find = (type: string) => devices.find(d => d.type === type)
  const Node = ({ label, ip, tone = 'unknown', sub }: { label: string; ip?: string; tone?: string; sub?: string }) => <div className={`topo-node ${tone}`}><div className="topo-icon">{tone === 'green' ? <CircleCheck size={17} /> : tone === 'red' ? <CircleX size={17} /> : <Router size={17} />}</div><div><strong>{label}</strong><small>{ip || sub || 'Not discovered'}</small></div></div>
  const gateway = devices.find(d => d.ip === network.gateway)
  const pi = find('Raspberry Pi')
  const esp = find('ESP32')
  const pc = find('PC')
  return <div className="topology"><div className="topo-layer"><Node label="Router / Gateway" ip={network.gateway} tone={gateway?.online ? 'green' : 'unknown'} /></div><div className="vertical-line" /><div className="topo-switch"><Node label="Managed Switch" sub="Inferred logical connection" tone="unknown" /></div><div className="branch-lines" /><div className="topo-devices"><Node label="Monitoring PC" ip={pc?.ip} tone={pc?.online ? 'green' : 'unknown'} /><Node label="Raspberry Pi" ip={pi?.ip} tone={pi?.online ? 'green' : pi ? 'red' : 'unknown'} /><Node label="ESP32" ip={esp?.ip} tone={esp?.online ? 'green' : esp ? 'red' : 'unknown'} sub="2.4 GHz Wi-Fi" /></div></div>
}

function EmptyState({ icon, title, text }: { icon: React.ReactNode; title: string; text: string }) { return <div className="empty-state"><div>{icon}</div><h3>{title}</h3><p>{text}</p></div> }

function SettingsView({ settings, expected, setSettings, setExpected, setError, saveDemoMode }: {
  settings: Settings; expected: ExpectedDevice[]; setSettings: (value: Settings) => void
  setExpected: (value: ExpectedDevice[]) => void; setError: (value: string) => void; saveDemoMode: (demo: boolean) => void
}) {
  const save = async () => {
    try {
      const saved = await api<Settings>('/api/settings', { method: 'PUT', body: JSON.stringify(settings) })
      setSettings(saved)
      await api('/api/expected-devices', { method: 'PUT', body: JSON.stringify(expected) })
    } catch (err) { setError(err instanceof Error ? err.message : 'Could not save settings') }
  }
  const updateDevice = (index: number, field: keyof ExpectedDevice, value: string | boolean) => setExpected(expected.map((item, i) => i === index ? { ...item, [field]: value } : item))
  return <>
    <section className="panel settings-section"><h3>Monitoring</h3><div className="form-grid"><label>Subnet<input value={settings.subnet} onChange={e => setSettings({ ...settings, subnet: e.target.value })} /></label><label>Gateway<input value={settings.gateway} onChange={e => setSettings({ ...settings, gateway: e.target.value })} /></label><label>Discovery range<input value={settings.discovery_range} onChange={e => setSettings({ ...settings, discovery_range: e.target.value })} /></label><label>Scan interval (seconds)<input type="number" min="5" value={settings.scan_interval} onChange={e => setSettings({ ...settings, scan_interval: Number(e.target.value) })} /></label></div></section>
    <section className="panel settings-section"><h3>Data source</h3><div className="demo-toggle"><div><strong>Demo Mode</strong><p>Use simulated devices and diagnostics instead of real network data.</p></div><button className={`toggle ${settings.demo_mode ? 'on' : ''}`} onClick={() => saveDemoMode(!settings.demo_mode)}><span /></button></div></section>
    <section className="panel settings-section"><h3>Expected devices</h3><div className="expected-list">{expected.map((device, index) => <div className="expected-row" key={device.id || index}><input value={device.name} onChange={e => updateDevice(index, 'name', e.target.value)} /><input value={device.ip} onChange={e => updateDevice(index, 'ip', e.target.value)} /><select value={device.type} onChange={e => updateDevice(index, 'type', e.target.value)}><option>Router</option><option>PC</option><option>Raspberry Pi</option><option>ESP32</option><option>Unknown</option></select><select value={device.connection} onChange={e => updateDevice(index, 'connection', e.target.value)}><option>Ethernet</option><option>Wi-Fi</option><option>Unknown</option></select><label className="required-label"><input type="checkbox" checked={device.required} onChange={e => updateDevice(index, 'required', e.target.checked)} /> Required</label></div>)}</div></section>
    <button className="button primary save-button" onClick={save}>Save changes</button>
  </>
}

export default App
