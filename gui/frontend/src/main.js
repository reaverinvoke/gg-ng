// gg-ng dashboard logic. Talks to the Wails-bound GGService when running
// inside the desktop app, and to an in-page demo backend otherwise (lets
// the UI be developed in a plain browser and screenshotted without the
// native shell).
import './app.css'

// ---------- backend bridge ------------------------------------------------

function mockBackend() {
  let logSeq = 0
  let relay = null
  let apps = []
  let appSeq = 0
  const nodes = [
    { name: 'túnel-cdn (payload)', protocol: 'ssh', addr: '1.2.3.4:443', link: 'ssh://demo@1.2.3.4:443?payload=...', active: true },
    { name: 'vless-cdn-01', protocol: 'vless', addr: '5.6.7.8:443', link: 'vless://demo@5.6.7.8:443', active: false },
    { name: 'ss2022-casa', protocol: 'shadowsocks', addr: '9.10.11.12:8388', link: 'ss://demo@9.10.11.12:8388', active: false },
  ]
  const logs = [
    { seq: ++logSeq, ts: '19:41:02', kind: 'sys', text: 'gg-ng 0.6.0-dev listo' },
    { seq: ++logSeq, ts: '19:41:02', kind: 'sys', text: 'nodo activo restaurado: túnel-cdn (payload) (1.2.3.4:443)' },
  ]
  const push = (kind, text) => logs.push({ seq: ++logSeq, ts: new Date().toTimeString().slice(0, 8), kind, text })
  return {
    async Status() {
      const st = { version: '0.6.0-dev', apps, latency: '142 ms', ip: '190.14.254.77' }
      const a = nodes.find((n) => n.active)
      if (a) st.node = { name: a.name, protocol: a.protocol, addr: a.addr, link: a.link }
      st.relay = relay || { port: 10800, lan: false, systemProxy: true, uptime: 312, conns: 5 }
      return st
    },
    async Nodes() { return nodes },
    async AddNode(link) {
      const name = link.split('#')[1] || 'nodo nuevo'
      nodes.push({ name, protocol: (link.split('://')[0] || '??'), addr: '—', link, active: false })
      push('sys', 'nodo añadido: ' + name)
      return { ok: true, name }
    },
    async SetActive(link) { nodes.forEach((n) => { n.active = n.link === link }) ; push('sys', 'nodo activo cambiado'); return { ok: true } },
    async RemoveNode(link) { const i = nodes.findIndex((n) => n.link === link); if (i >= 0) nodes.splice(i, 1); return { ok: true } },
    async Subscription() { return '' },
    async SetSubscription() { return { ok: true } },
    async RefreshSubscription() {
      push('sys', 'suscripción: 3 nodos parseados')
      return { ok: true, nodes: nodes.slice(0, 3).map((n) => ({ ...n, active: false })) }
    },
    async Probe() { push('sys', 'prueba OK (túnel-cdn (payload)): salida 190.14.254.77, 142 ms'); return { ok: true, ms: 142, ip: '190.14.254.77', name: 'túnel-cdn (payload)' } },
    async StartProxy(port, lan, system) {
      relay = { port, lan, systemProxy: system, uptime: 0, conns: 0 }
      push('sys', `relay local iniciado en 127.0.0.1:${port}`)
      if (system) push('sys', `proxy de sistema GNOME configurado: socks5://127.0.0.1:${port}`)
      return { ok: true, port }
    },
    async StopProxy() { relay = null; push('sys', 'relay detenido'); return { ok: true } },
    async LaunchApp(command) {
      const id = ++appSeq
      apps = apps.concat({ id, command, started: 0, running: true, err: '' })
      push('app', `lanzando #${id}: ${command}`)
      return { ok: true, id }
    },
    async StopApp(id) { apps.forEach((a) => { if (a.id === id) a.running = false }); push('app', `app #${id} detenida`); return { ok: true } },
    async ClearApp(id) { apps = apps.filter((a) => a.id !== id); return { ok: true } },
    async Recents() { return ['curl https://ifconfig.me', 'firefox --private-window'] },
    async Logs(since) { const out = logs.filter((l) => l.seq > since); return out },
  }
}

async function realBackend() {
  const svc = await import('../bindings/github.com/gg-ng/gg-ng/gui/ggservice.js')
  return {
    Status: svc.Status, Nodes: svc.Nodes, AddNode: svc.AddNode, SetActive: svc.SetActive,
    RemoveNode: svc.RemoveNode, Subscription: svc.Subscription, SetSubscription: svc.SetSubscription,
    RefreshSubscription: svc.RefreshSubscription, Probe: svc.Probe,
    StartProxy: svc.StartProxy, StopProxy: svc.StopProxy,
    LaunchApp: svc.LaunchApp, StopApp: svc.StopApp, ClearApp: svc.ClearApp,
    Recents: svc.Recents, Logs: svc.Logs,
  }
}

const isDemo = !window._wails
const api = isDemo ? mockBackend() : await realBackend().catch((e) => {
  console.error('bindings unavailable, falling back to demo', e)
  return mockBackend()
})

// ---------- UI -------------------------------------------------------------

const $ = (id) => document.getElementById(id)
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]))

// accent
const accents = { warp: '#f6821f', aurora: '#4f8cff', lime: '#2fbf71', rose: '#ff5c8a' }
document.querySelectorAll('.accent').forEach((b) => {
  b.onclick = () => {
    document.querySelectorAll('.accent').forEach((x) => x.classList.remove('selected'))
    b.classList.add('selected')
    document.documentElement.style.setProperty('--accent', accents[b.dataset.accent])
    document.documentElement.style.setProperty('--accent-soft', accents[b.dataset.accent] + '24')
    localStorage.setItem('ggng.accent', b.dataset.accent)
  }
})
const savedAccent = localStorage.getItem('ggng.accent')
if (savedAccent && accents[savedAccent]) document.querySelector(`[data-accent="${savedAccent}"]`)?.click()

// navigation
document.querySelectorAll('.nav-item').forEach((b) => {
  b.onclick = () => showPage(b.dataset.page)
})
document.querySelectorAll('[data-goto]').forEach((b) => { b.onclick = () => showPage(b.dataset.goto) })
function showPage(name) {
  document.querySelectorAll('.nav-item').forEach((x) => x.classList.toggle('active', x.dataset.page === name))
  document.querySelectorAll('.page').forEach((x) => x.classList.toggle('active', x.id === 'page-' + name))
}

// ---- estado ----
let lastLogSeq = 0

async function refreshStatus() {
  const st = await api.Status()
  if (st.latency) $('stat-latency').textContent = st.latency
  if (st.ip) $('stat-ip').textContent = st.ip
  const node = st.node
  const chip = $('status-chip')
  const side = $('side-status')
  const connected = !!(node && st.relay)
  chip.textContent = connected ? 'CONECTADO' : (node ? 'NODO LISTO' : 'DESCONECTADO')
  chip.className = 'chip ' + (connected ? 'on' : 'off')
  side.textContent = chip.textContent
  side.className = 'side-chip ' + (connected ? 'on' : 'off')
  $('hero-node').textContent = node ? node.name : 'Sin nodo activo'
  $('hero-addr').textContent = node
    ? `${node.protocol} · ${node.addr}` + (st.relay ? ` · relay en :${st.relay.port}` : '')
    : 'Pega un share-link o usa una suscripción para empezar'
  $('stat-conns').textContent = st.relay ? st.relay.conns : 0
  $('mode-relay-state').textContent = st.relay
    ? `Activo en :${st.relay.port}${st.relay.lan ? ' (LAN)' : ''} · ${st.relay.uptime}s · ${st.relay.conns} conexiones`
    : 'Detenido'
  $('mode-system-state').textContent = st.relay && st.relay.systemProxy
    ? `Proxy de sistema activo → socks5://127.0.0.1:${st.relay.port}`
    : 'Requiere iniciar Proxy local con la casilla marcada'
  $('mode-apps-state').textContent = st.apps.length
    ? `${st.apps.filter((a) => a.running).length} en ejecución de ${st.apps.length}`
    : '—'
  $('about-text').textContent = `gg-ng ${st.version} · librería, CLI y GUI modulares · Wails v3 · modos adaptados de pywarp`
  renderApps(st.apps)
}

async function refreshNodes() {
  const nodes = await api.Nodes()
  const host = $('nodes-list')
  host.textContent = ''
  if (!nodes.length) {
    host.innerHTML = '<div class="hint">Aún no hay nodos guardados.</div>'
  }
  for (const n of nodes) {
    const el = document.createElement('div')
    el.className = 'node' + (n.active ? ' active' : '')
    el.innerHTML = `
      <span class="tag proto">${esc(n.protocol)}</span>
      <span class="n-name">${esc(n.name)}</span>
      <span class="n-meta">${esc(n.addr)}</span>
      ${n.active ? '<span class="tag">ACTIVO</span>' : '<button class="btn" data-act="use">Usar</button>'}
      <button class="btn danger" data-act="del">✕</button>`
    el.querySelector('[data-act="use"]')?.addEventListener('click', async () => {
      await api.SetActive(n.link); await refreshNodes(); await refreshStatus()
    })
    el.querySelector('[data-act="del"]')?.addEventListener('click', async () => {
      await api.RemoveNode(n.link); await refreshNodes()
    })
    host.appendChild(el)
  }
}

$('btn-add-node').onclick = async () => {
  const v = $('input-link').value.trim()
  if (!v) return
  const r = await api.AddNode(v)
  if (r.ok) { $('input-link').value = ''; await refreshNodes(); await refreshStatus() } else alert(r.error)
}

$('btn-save-sub').onclick = async () => { await api.SetSubscription($('input-sub').value.trim()); $('btn-save-sub').textContent = 'Guardado ✓' }
$('btn-refresh-sub').onclick = async () => {
  $('input-sub').value = $('input-sub').value || await api.Subscription()
  const r = await api.RefreshSubscription()
  const host = $('sub-nodes')
  host.textContent = ''
  if (!r.ok) { host.innerHTML = `<div class="hint">${esc(r.error)}</div>`; return }
  for (const n of r.nodes) {
    const el = document.createElement('div')
    el.className = 'node'
    el.innerHTML = `
      <span class="tag proto">${esc(n.protocol)}</span>
      <span class="n-name">${esc(n.name)}</span>
      <span class="n-meta">${esc(n.addr)}</span>
      <button class="btn" data-act="use">Usar</button>`
    el.querySelector('[data-act="use"]').onclick = async () => {
      await api.AddNode(n.link); await refreshNodes(); await refreshStatus()
    }
    host.appendChild(el)
  }
}

$('btn-probe').onclick = async () => {
  const b = $('btn-probe')
  b.disabled = true; b.textContent = 'Probando…'
  const r = await api.Probe()
  b.disabled = false; b.textContent = 'Probar nodo'
  if (r.ok) {
    $('stat-latency').textContent = r.ms + ' ms'
    $('stat-ip').textContent = r.ip
  } else {
    $('stat-latency').textContent = '✗'
    $('stat-ip').textContent = '—'
    alert(r.error || 'sin respuesta')
  }
}

// ---- modos ----
$('btn-start-proxy').onclick = async () => {
  const port = parseInt($('mode-port').value, 10)
  const r = await api.StartProxy(port, $('mode-lan').checked, $('mode-system').checked)
  if (!r.ok) alert(r.error)
  await refreshStatus()
}
$('btn-stop-proxy').onclick = async () => { await api.StopProxy(); await refreshStatus() }

// ---- apps ----
async function refreshRecents() {
  const recents = await api.Recents()
  const host = $('recents')
  host.textContent = ''
  for (const c of recents) {
    const b = document.createElement('button')
    b.className = 'recent'
    b.textContent = c
    b.onclick = () => { $('input-cmd').value = c }
    host.appendChild(b)
  }
}
$('btn-launch').onclick = async () => {
  const v = $('input-cmd').value.trim()
  if (!v) return
  const r = await api.LaunchApp(v)
  if (!r.ok) alert(r.error)
  await refreshStatus()
}
function renderApps(apps) {
  const body = $('apps-body')
  body.textContent = ''
  if (!apps.length) { body.innerHTML = '<tr><td colspan="5" class="hint">Nada en ejecución.</td></tr>'; return }
  for (const a of apps) {
    const tr = document.createElement('tr')
    const pill = a.running ? '<span class="pill run">ACTIVA</span>'
      : (a.err ? '<span class="pill err">ERROR</span>' : '<span class="pill done">FIN</span>')
    tr.innerHTML = `
      <td>${a.id}</td>
      <td class="cmd">${esc(a.command)}</td>
      <td>${a.started}s</td>
      <td>${pill}</td>
      <td>${a.running
        ? `<button class="btn danger" data-act="stop">Detener</button>`
        : `<button class="btn" data-act="clear">Quitar</button>`}</td>`
    tr.querySelector('[data-act="stop"]')?.addEventListener('click', async () => { await api.StopApp(a.id); await refreshStatus() })
    tr.querySelector('[data-act="clear"]')?.addEventListener('click', async () => { await api.ClearApp(a.id); await refreshStatus() })
    body.appendChild(tr)
  }
}

// ---- registro ----
async function refreshLog() {
  const entries = await api.Logs(lastLogSeq)
  if (!entries.length) return
  const host = $('log')
  for (const e of entries) {
    lastLogSeq = e.seq
    const el = document.createElement('div')
    el.className = 'log-line'
    el.innerHTML = `<span class="t">${esc(e.ts)}</span><span class="k ${esc(e.kind)}">${esc(e.kind)}</span><span class="m">${esc(e.text)}</span>`
    host.appendChild(el)
  }
  host.scrollTop = host.scrollHeight
}

// ---- boot & polling ----
refreshStatus(); refreshNodes(); refreshRecents(); refreshLog()
setInterval(refreshStatus, 1200)
setInterval(refreshLog, 900)
// demo mode ships a pre-connected state from the mock backend
