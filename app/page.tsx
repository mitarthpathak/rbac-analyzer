'use client'

import { useEffect, useMemo, useState } from 'react'
import {
  Activity,
  ArrowDown,
  ArrowRight,
  Check,
  ChevronRight,
  CircleDot,
  Copy,
  Download,
  FileJson,
  FolderOpen,
  GitBranch,
  KeyRound,
  LockKeyhole,
  Network,
  Play,
  Search,
  Server,
  ShieldCheck,
  Sun,
  Moon,
  Terminal,
  TriangleAlert,
  X,
  Zap,
} from 'lucide-react'

type Primitive = 'pod_sa' | 'impersonate' | 'secret_token' | 'bind_role'
type Hop = { from: string; to: string; primitive: Primitive; explanation: string; objects: { kind: string; namespace: string; name: string; rule?: string }[] }
type Path = { path_id: string; source_principal: string; target: string; hop_count: number; primitives: Primitive[]; hops: Hop[]; remediation: { action: string; detail: string; verified: boolean } }

const primitiveMeta: Record<Primitive, { label: string; short: string; icon: typeof KeyRound }> = {
  pod_sa: { label: 'pod service account', short: 'POD_SA', icon: Server },
  impersonate: { label: 'impersonation', short: 'IMPERSONATE', icon: KeyRound },
  secret_token: { label: 'secret token read', short: 'SECRET_TOKEN', icon: LockKeyhole },
  bind_role: { label: 'role binding', short: 'BIND_ROLE', icon: GitBranch },
}

const paths: Path[] = [
  {
    path_id: 'p001', source_principal: 'sa:team/sa-a', target: 'ADMIN_EQUIVALENT', hop_count: 3, primitives: ['pod_sa', 'secret_token', 'impersonate'],
    hops: [
      { from: 'sa:team/sa-a', to: 'sa:team/sa-c', primitive: 'pod_sa', explanation: 'sa-a can create pods in namespace team and may run as sa-c, which holds strictly greater permissions.', objects: [{ kind: 'RoleBinding', namespace: 'team', name: 'bind-pod-creator', rule: 'verbs: [create] · resources: [pods]' }, { kind: 'Role', namespace: 'team', name: 'role-pod-creator', rule: 'resourceNames: []' }, { kind: 'ServiceAccount', namespace: 'team', name: 'sa-c' }] },
      { from: 'sa:team/sa-c', to: 'sa:kube-system/sa-bootstrap', primitive: 'secret_token', explanation: 'sa-c can read a Secret containing the long-lived token for a bootstrap account.', objects: [{ kind: 'Role', namespace: 'team', name: 'role-read-secrets', rule: 'verbs: [get] · resources: [secrets]' }, { kind: 'Secret', namespace: 'team', name: 'bootstrap-token', rule: 'type: kubernetes.io/service-account-token' }] },
      { from: 'sa:kube-system/sa-bootstrap', to: 'sa:kube-system/sa-root', primitive: 'impersonate', explanation: 'The bootstrap account may impersonate sa-root, the cluster-admin-equivalent principal.', objects: [{ kind: 'ClusterRoleBinding', namespace: '—', name: 'bind-bootstrap-impersonate', rule: 'verbs: [impersonate] · resources: [serviceaccounts]' }, { kind: 'ClusterRole', namespace: '—', name: 'role-impersonate-root', rule: 'resourceNames: [sa-root]' }] },
    ], remediation: { action: 'remove_verb', detail: "Remove verb 'get' for resource 'secrets' from rule 0 of Role/team/role-read-secrets.", verified: true },
  },
  {
    path_id: 'p002', source_principal: 'sa:payments/worker', target: 'ADMIN_EQUIVALENT', hop_count: 2, primitives: ['bind_role', 'impersonate'],
    hops: [
      { from: 'sa:payments/worker', to: 'sa:payments/reconciler', primitive: 'bind_role', explanation: 'worker can create a RoleBinding for a role that grants more power than worker currently holds.', objects: [{ kind: 'Role', namespace: 'payments', name: 'role-binding-manager', rule: 'verbs: [create] · resources: [rolebindings]' }, { kind: 'ClusterRole', namespace: '—', name: 'cluster-admin', rule: 'rules: 15 · unrestricted' }] },
      { from: 'sa:payments/reconciler', to: 'sa:kube-system/sa-root', primitive: 'impersonate', explanation: 'The newly bound reconciler identity can impersonate the cluster-admin-equivalent root account.', objects: [{ kind: 'RoleBinding', namespace: 'payments', name: 'bind-reconciler-admin', rule: 'roleRef: cluster-admin' }, { kind: 'ClusterRole', namespace: '—', name: 'role-impersonate-root', rule: 'verbs: [impersonate]' }] },
    ], remediation: { action: 'delete_binding', detail: 'Delete RoleBinding payments/bind-reconciler-admin. The binding was not referenced by any workload.', verified: true },
  },
  {
    path_id: 'p003', source_principal: 'sa:observability/scraper', target: 'ADMIN_EQUIVALENT', hop_count: 2, primitives: ['secret_token', 'pod_sa'],
    hops: [
      { from: 'sa:observability/scraper', to: 'sa:team/sa-c', primitive: 'secret_token', explanation: 'scraper reads a mirrored Secret with sa-c credentials through a broad namespace read rule.', objects: [{ kind: 'Role', namespace: 'observability', name: 'role-metrics-reader', rule: 'verbs: [get,list] · resources: [secrets]' }, { kind: 'Secret', namespace: 'observability', name: 'team-c-token', rule: 'label: mirror=true' }] },
      { from: 'sa:team/sa-c', to: 'sa:kube-system/sa-root', primitive: 'pod_sa', explanation: 'sa-c can launch a privileged pod under the root service account in a namespace with pod security exceptions.', objects: [{ kind: 'RoleBinding', namespace: 'team', name: 'bind-pod-creator', rule: 'verbs: [create] · resources: [pods]' }, { kind: 'ServiceAccount', namespace: 'kube-system', name: 'sa-root', rule: 'automountServiceAccountToken: true' }] },
    ], remediation: { action: 'remove_verb', detail: "Remove 'secrets' from the resources list in Role/observability/role-metrics-reader.", verified: true },
  },
  {
    path_id: 'p004', source_principal: 'sa:ci/build-runner', target: 'ADMIN_EQUIVALENT', hop_count: 1, primitives: ['bind_role'],
    hops: [{ from: 'sa:ci/build-runner', to: 'sa:kube-system/sa-root', primitive: 'bind_role', explanation: 'build-runner can bind cluster-admin directly because its binding-manager role is scoped too broadly.', objects: [{ kind: 'ClusterRole', namespace: '—', name: 'ci-role-binder', rule: 'verbs: [bind] · resources: [clusterroles]' }, { kind: 'ClusterRoleBinding', namespace: '—', name: 'bind-ci-role-binder', rule: 'subjects: [sa:ci/build-runner]' }, { kind: 'ClusterRole', namespace: '—', name: 'cluster-admin', rule: 'rules: 15 · unrestricted' }], }], remediation: { action: 'scope_resource', detail: "Replace resources: ['clusterroles'] with resourceNames: ['ci-job-role'] in ClusterRole/ci-role-binder.", verified: true },
  },
]

const summary = { objects: 15, principals: 4, paths: 4, admin: 1 }
const primitiveOrder: Primitive[] = ['pod_sa', 'impersonate', 'secret_token', 'bind_role']

function Pill({ children, danger = false }: { children: React.ReactNode; danger?: boolean }) { return <span className={`pill ${danger ? 'pill-danger' : ''}`}>{children}</span> }
function Logo() { return <div className="logo-mark" aria-label="RBAC Analyzer"><span /><span /><span /></div> }

function ThemeToggle() {
  const [theme, setTheme] = useState<'light' | 'dark'>('dark')
  useEffect(() => {
    const stored = window.localStorage.getItem('rbac-theme') as 'light' | 'dark' | null
    const next = stored ?? (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark')
    setTheme(next)
    document.documentElement.dataset.theme = next
  }, [])
  const toggle = () => {
    const next = theme === 'dark' ? 'light' : 'dark'
    setTheme(next)
    document.documentElement.dataset.theme = next
    window.localStorage.setItem('rbac-theme', next)
  }
  return <button className="theme-toggle" onClick={toggle} aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`} title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}>{theme === 'dark' ? <Sun /> : <Moon />}<span>{theme}</span></button>
}

function Landing({ onRun }: { onRun: () => void }) {
  const [step, setStep] = useState(0)
  return <main className="landing-shell">
    <nav className="topbar landing-nav"><div className="brand"><Logo /><span>RBAC <em>Analyzer</em></span></div><div className="nav-meta"><span className="status-dot" />offline / local analysis</div><div className="nav-actions"><ThemeToggle /><button className="text-button" onClick={onRun}>open workspace <ArrowRight /></button></div></nav>
    <section className="hero-grid">
      <div className="hero-copy reveal"><Pill>STATIC ANALYSIS FOR KUBERNETES RBAC</Pill><h1>Permissions look ordinary.<br /><span>Paths reveal impact.</span></h1><p className="hero-lede">RBAC Analyzer maps how ordinary-looking bindings compose into privilege-escalation paths, so teams can review and fix them before deployment.</p><button className="primary-button" onClick={onRun}><Play /> run an offline scan <span>⌘↵</span></button><p className="micro-copy"><ShieldCheck /> no manifests leave this machine</p></div>
      <div className="hero-terminal reveal reveal-delay"><div className="terminal-head"><span>chain_preview.yaml</span><span>READ ONLY</span></div><div className="terminal-body"><div className="line-comment"># each permission is individually legitimate</div><div className={`code-line ${step >= 1 ? 'active' : ''}`} onMouseEnter={() => setStep(1)}><b>01</b><span>sa-a</span><ArrowRight /><span className="code-dim">create pods</span></div><div className={`code-line ${step >= 2 ? 'active' : ''}`} onMouseEnter={() => setStep(2)}><b>02</b><span>sa-c</span><ArrowRight /><span className="code-dim">read token secret</span></div><div className={`code-line ${step >= 3 ? 'active' : ''}`} onMouseEnter={() => setStep(3)}><b>03</b><span>bootstrap</span><ArrowRight /><span className="code-dim">impersonate sa-root</span></div><div className="terminal-result"><span className="result-arrow">↳</span><strong>ADMIN_EQUIVALENT</strong><small>path p001 · 3 hops · path found</small></div></div></div>
    </section>
    <section className="story-section"><div className="section-kicker">01 / THE PROBLEM</div><div className="story-layout"><h2>A → B → C<br /><span>→ ADMIN</span></h2><div className="story-body"><p>Traditional RBAC review asks: <i>&ldquo;What does this permission allow?&rdquo;</i> We ask a more useful question:</p><div className="quote-line">What can this identity become?</div><p className="muted">The dangerous capability is often not a single rule. It&apos;s the composition of three boring ones — across namespaces, roles, and service accounts.</p></div></div><div className="story-chain">{['create pods', 'read secret', 'impersonate'].map((item, i) => <div key={item} className="story-node" style={{ transitionDelay: `${i * 120}ms` }}><span>0{i + 1}</span><strong>{item}</strong><small>{['pod_sa', 'secret_token', 'impersonate'][i]}</small></div>)}<ArrowRight className="story-arrow" /><div className="story-node terminal-node"><span>!</span><strong>cluster-admin</strong><small>reachable</small></div></div></section>
    <section className="drop-section"><div className="drop-card"><div><div className="section-kicker">02 / START WITH A BUNDLE</div><h2>See what your bindings<br />are really capable of.</h2><p>Point the analyzer at a folder of YAML manifests. Everything runs locally. No cluster connection. No upload.</p></div><button className="drop-zone" onClick={onRun}><FolderOpen /><strong>select manifest folder</strong><span>or drop a directory here</span><kbd>⌘ K</kbd></button></div></section>
    <footer className="landing-footer"><span><Logo /> RBAC Analyzer</span><span>local analysis · schema 1.0</span></footer>
  </main>
}

function Sidebar({ view, setView, onReset }: { view: string; setView: (v: string) => void; onReset: () => void }) { return <aside className="sidebar"><div className="brand"><Logo /><span>RBAC <em>Analyzer</em></span></div><div className="sidebar-theme"><ThemeToggle /></div><div className="bundle-label">ANALYSIS BUNDLE <strong>multihop_02</strong><span>15 objects · local</span></div><nav className="side-nav"><div className="side-heading">WORKSPACE</div>{[['overview', Activity], ['paths', GitBranch], ['graph', Network], ['remediation', ShieldCheck]].map(([id, Icon]) => <button key={id as string} className={view === id ? 'active' : ''} onClick={() => setView(id as string)}><Icon /><span>{id as string}</span>{id === 'paths' && <b>4</b>}</button>)}<div className="side-heading side-heading-spaced">EXPORT</div><button onClick={() => setView('json')} className={view === 'json' ? 'active' : ''}><FileJson /><span>raw JSON</span></button></nav><div className="side-bottom"><div className="scan-state"><span className="status-dot" />scan complete<strong>2026-09-12 14:32</strong></div><button className="new-scan" onClick={onReset}><Zap /> new scan</button></div></aside> }

function WorkspaceHeader({ title, eyebrow, onJson }: { title: string; eyebrow: string; onJson: () => void }) { return <header className="workspace-header"><div><div className="section-kicker">{eyebrow}</div><h1>{title}</h1></div><div className="header-actions"><ThemeToggle /><span className="offline-badge"><span className="status-dot" /> offline</span><button className="icon-button" aria-label="Export raw JSON" onClick={onJson}><Download /></button></div></header> }
function StatCard({ label, value, note, danger }: { label: string; value: string; note: string; danger?: boolean }) { return <div className={`stat-card ${danger ? 'stat-danger' : ''}`}><span>{label}</span><strong>{value}</strong><small>{note}</small></div> }
function PrimitiveBars() { return <div className="panel primitive-panel"><div className="panel-head"><div><div className="section-kicker">ESCALATION PRIMITIVES</div><h2>Observed in paths</h2></div><span className="count-label">4 types</span></div><div className="primitive-list">{primitiveOrder.map((primitive) => { const count = paths.filter(p => p.primitives.includes(primitive)).length; const M = primitiveMeta[primitive].icon; return <div className="primitive-row" key={primitive}><M /><span>{primitiveMeta[primitive].label}</span><div className="bar"><i style={{ width: `${count * 25}%` }} /></div><b>{count}</b></div> })}</div></div> }

function Overview({ setView, setSelected }: { setView: (v: string) => void; setSelected: (id: string) => void }) { return <><WorkspaceHeader eyebrow="ANALYSIS / OVERVIEW" title="Scan overview" onJson={() => setView('json')} /><div className="stat-grid"><StatCard label="objects scanned" value="15" note="across 4 namespaces" /><StatCard label="principals analyzed" value="04" note="service accounts" /><StatCard label="paths found" value="04" note="all reach admin-equivalent" danger /><StatCard label="admin-equivalent" value="01" note="sa:kube-system/sa-root" /></div><div className="overview-grid"><PrimitiveBars /><div className="panel admin-panel"><div className="panel-head"><div><div className="section-kicker">HIGH-VALUE PRINCIPALS</div><h2>Already admin-equivalent</h2></div><TriangleAlert /></div><div className="principal-line"><div className="principal-avatar">R</div><div><strong>sa:kube-system/sa-root</strong><span>ClusterRoleBinding / cluster-admin</span></div><Pill danger>ROOT</Pill></div><div className="panel-foot">This principal is the terminal target for all 4 discovered paths.</div></div></div><div className="panel recent-panel"><div className="panel-head"><div><div className="section-kicker">DISCOVERED ROUTES</div><h2>Highest-impact escalation paths</h2></div><button className="text-button" onClick={() => setView('paths')}>view all <ArrowRight /></button></div><div className="path-table">{paths.slice(0, 3).map(path => <PathRow key={path.path_id} path={path} onClick={() => { setSelected(path.path_id); setView('detail') }} />)}</div></div></> }
function PathRow({ path, onClick }: { path: Path; onClick: () => void }) { return <button className="path-row" onClick={onClick}><span className="path-id">{path.path_id}</span><span className="path-source">{path.source_principal}</span><span className="path-hops"><i>{path.hop_count}</i> hops</span><span className="primitive-tags">{path.primitives.map(p => <Pill key={p}>{primitiveMeta[p].short}</Pill>)}</span><span className="path-target"><span className="route-line" />ADMIN_EQUIVALENT</span><ChevronRight /></button> }
function PathsView({ setView, setSelected, filter, setFilter }: { setView: (v: string) => void; setSelected: (id: string) => void; filter: string; setFilter: (v: string) => void }) { const filtered = useMemo(() => paths.filter(p => filter === 'all' || p.primitives.includes(filter as Primitive)), [filter]); return <><WorkspaceHeader eyebrow="ANALYSIS / PATHS" title="Escalation paths" onJson={() => setView('json')} /><div className="filter-bar"><span>showing {filtered.length} of 4 paths</span><div className="filter-options">{['all', ...primitiveOrder].map(item => <button key={item} className={filter === item ? 'selected' : ''} onClick={() => setFilter(item)}>{item === 'all' ? 'all primitives' : primitiveMeta[item as Primitive].short}</button>)}</div></div><div className="panel full-path-panel"><div className="path-table path-table-large">{filtered.map(path => <PathRow key={path.path_id} path={path} onClick={() => { setSelected(path.path_id); setView('detail') }} />)}</div></div></> }
function DetailView({ path, setView }: { path: Path; setView: (v: string) => void }) { return <><WorkspaceHeader eyebrow={`ANALYSIS / PATHS / ${path.path_id}`} title={path.source_principal} onJson={() => setView('json')} /><div className="detail-toolbar"><button className="back-button" onClick={() => setView('paths')}><ArrowRight /> all paths</button><Pill danger>ADMIN_EQUIVALENT reachable</Pill><span className="detail-meta">{path.hop_count} hops · {path.path_id}</span></div><div className="detail-grid"><div className="panel chain-panel"><div className="panel-head"><div><div className="section-kicker">PATH ANALYSIS</div><h2>Hop chain</h2></div><span className="chain-label">source → target</span></div><div className="hop-chain">{path.hops.map((hop, i) => <div className="hop-block" key={`${hop.from}-${hop.to}`}><div className="hop-identity"><span className="hop-index">0{i + 1}</span><strong>{hop.from}</strong><ArrowRight /><strong className="hop-dest">{hop.to}</strong><Pill>{primitiveMeta[hop.primitive].short}</Pill></div><div className="hop-content"><div className="hop-explanation"><span className="section-kicker">WHY THIS WORKS</span><p>{hop.explanation}</p></div><div className="evidence"><span className="section-kicker">EVIDENCE / KUBERNETES OBJECTS</span>{hop.objects.map(obj => <div className="evidence-row" key={`${obj.kind}-${obj.name}`}><span className="kind-label">{obj.kind}</span><code>{obj.namespace === '—' ? '' : `${obj.namespace}/`}{obj.name}</code><span>{obj.rule}</span></div>)}</div></div>{i < path.hops.length - 1 && <div className="hop-connector"><ArrowDown /></div>}</div>)}</div></div><Remediation path={path} /></div></> }
function Remediation({ path }: { path: Path }) { return <div className="panel remediation-card"><div className="verified-stamp"><Check /></div><div className="section-kicker">MINIMAL REMEDIATION</div><h2>Break the chain at the narrowest point.</h2><p>{path.remediation.detail}</p><div className="verify-line"><Check /><span>fix confirmed</span><small>confirmed by re-running the analysis after applying the fix</small></div><div className="diff-box"><span>- permission to change</span><code>{path.remediation.detail}</code><span className="diff-add">+ path no longer reachable after re-analysis</span></div></div> }
function GraphView({ setView, setSelected }: { setView: (v: string) => void; setSelected: (id: string) => void }) { return <><WorkspaceHeader eyebrow="ANALYSIS / GRAPH" title="Principal graph" onJson={() => setView('json')} /><div className="graph-toolbar"><span><i className="legend-dot danger-dot" /> escalation route <i className="legend-dot neutral-dot" /> observed relation</span><span>4 principals · 7 edges</span></div><div className="panel graph-panel"><svg viewBox="0 0 800 430" role="img" aria-label="Graph showing escalation routes between service accounts"><defs><marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8" fill="none" stroke="currentColor" strokeWidth="1" /></marker></defs><path className="edge danger-edge" d="M145 115 C270 75 335 78 425 115" markerEnd="url(#arrow)" /><path className="edge danger-edge" d="M500 150 C580 180 600 270 670 300" markerEnd="url(#arrow)" /><path className="edge danger-edge" d="M145 315 C270 250 350 235 425 170" markerEnd="url(#arrow)" /><path className="edge neutral-edge" d="M145 115 C250 200 310 230 425 170" markerEnd="url(#arrow)" /><path className="edge danger-edge" d="M500 150 C570 110 625 105 670 300" markerEnd="url(#arrow)" /><GraphNode x={90} y={80} label="sa-a" namespace="team" /><GraphNode x={425} y={115} label="sa-c" namespace="team" /><GraphNode x={90} y={280} label="scraper" namespace="observability" /><GraphNode x={425} y={300} label="bootstrap" namespace="kube-system" /><GraphNode x={650} y={280} label="sa-root" namespace="kube-system" root /></svg><div className="graph-caption"><span>Drag to inspect relationship graph</span><button onClick={() => { setSelected('p001'); setView('detail') }}>open escalation path <ArrowRight /></button></div></div></> }
function GraphNode({ x, y, label, namespace, root }: { x: number; y: number; label: string; namespace: string; root?: boolean }) { return <g className={`graph-node ${root ? 'root-node' : ''}`}><circle cx={x} cy={y} r={root ? 35 : 29} /><circle className="node-inner" cx={x} cy={y} r={root ? 23 : 18} /><text x={x} y={y - 3} textAnchor="middle">{label}</text><text className="namespace" x={x} y={y + 10} textAnchor="middle">{namespace}</text><text className="node-label" x={x} y={y + 62} textAnchor="middle">{root ? 'ADMIN_EQUIVALENT' : 'service account'}</text></g> }
function JsonView({ onClose }: { onClose: () => void }) { const [copied, setCopied] = useState(false); const json = JSON.stringify({ schema_version: '1.0', bundle: { input_path: 'examples/multihop_02', object_count: 15, principals_analyzed: 4 }, summary: { paths_found: 4, admin_equivalent_principals: ['sa:kube-system/sa-root'], primitives_observed: primitiveOrder }, paths }, null, 2); return <div className="json-overlay"><div className="json-modal"><div className="json-head"><div><div className="section-kicker">EXPORT / RAW RESULT</div><h2>analysis.json</h2></div><div><button className="icon-button" onClick={() => { navigator.clipboard?.writeText(json); setCopied(true) }} aria-label="Copy JSON"><Copy />{copied && <span className="copied-label">copied</span>}</button><button className="icon-button" onClick={onClose} aria-label="Close JSON"><X /></button></div></div><pre>{json}</pre><div className="json-foot"><span>schema_version: 1.0 · {json.length.toLocaleString()} bytes</span><button className="primary-button small" onClick={() => { const blob = new Blob([json], { type: 'application/json' }); const url = URL.createObjectURL(blob); const a = document.createElement('a'); a.href = url; a.download = 'rbac-analysis.json'; a.click(); URL.revokeObjectURL(url) }}><Download /> download JSON</button></div></div></div> }
function ScanTransition({ onDone }: { onDone: () => void }) { const [progress, setProgress] = useState(0); useState(() => { const timer = setInterval(() => setProgress(p => { if (p >= 100) { clearInterval(timer); setTimeout(onDone, 400); return 100 } return p + 20 }), 300); return () => clearInterval(timer) }); const steps = ['reading manifest bundle', 'building capability model', 'building directed graph', 'searching for admin-equivalent paths', 're-running analysis after the fix']; return <main className="scan-screen"><div className="scan-box"><Logo /><div className="section-kicker">OFFLINE ANALYSIS</div><h1>finding paths through<br /><span>multihop_02</span></h1><div className="scan-progress"><i style={{ width: `${progress}%` }} /></div><div className="scan-steps">{steps.map((step, i) => <div key={step} className={progress >= (i + 1) * 20 ? 'done' : ''}><span>{progress >= (i + 1) * 20 ? '✓' : '·'}</span>{step}</div>)}</div><span className="scan-percent">{progress}%</span></div></main> }

export default function Page() {
  const [mode, setMode] = useState<'landing' | 'scan' | 'workspace'>('landing')
  const [view, setView] = useState('overview'); const [selected, setSelected] = useState('p001'); const [filter, setFilter] = useState('all')
  const selectedPath = paths.find(path => path.path_id === selected) ?? paths[0]
  if (mode === 'landing') return <Landing onRun={() => setMode('scan')} />
  if (mode === 'scan') return <ScanTransition onDone={() => setMode('workspace')} />
  return <div className="app-shell"><Sidebar view={view} setView={setView} onReset={() => setMode('landing')} /><main className="workspace">{view === 'overview' && <Overview setView={setView} setSelected={setSelected} />}{view === 'paths' && <PathsView setView={setView} setSelected={setSelected} filter={filter} setFilter={setFilter} />}{view === 'detail' && <DetailView path={selectedPath} setView={setView} />}{view === 'graph' && <GraphView setView={setView} setSelected={setSelected} />}{view === 'remediation' && <><WorkspaceHeader eyebrow="ANALYSIS / REMEDIATION" title="Verified remediations" onJson={() => setView('json')} /><div className="remediation-list">{paths.map(path => <button className="remediation-row" key={path.path_id} onClick={() => { setSelected(path.path_id); setView('detail') }}><Check /><span><strong>{path.path_id}</strong>{path.remediation.detail}</span><Pill><span title="Confirmed by re-running the analysis after applying the fix">CONFIRMED</span></Pill><ChevronRight /></button>)}</div></>}{view === 'json' && <JsonView onClose={() => setView('overview')} />}</main></div>
}
