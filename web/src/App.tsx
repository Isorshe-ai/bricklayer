import { useEffect, useState } from 'react'
import './App.css'

type Resource = { id: string; name: string; hostname: string; address: string; status: string }
type Finding = { id: string; title: string; severity: string; status: string; category?: string; evidence: Record<string,string> }
type Summary = { resources: number; active_findings: number; pending_approvals: number; environments: number }
type AuthUser = { id:string; email:string; display_name:string; organisation_id:string; role:string }
type Agent = { id:string; name:string; agent_version:string; status:string; last_seen_at:string; resource_id:string }
type DiscoveryJob = { id:string; discovery_method:string; status:string; created_at:string }
type Policy = { id:string; name:string; description:string; category:string; severity:string; status:string }
type Baseline = { id:string; name:string; description:string; state:Record<string,string>; status:string }
type RemediationPlan = { id:string; finding_id:string; adapter:string; action_type:string; status:string; plan_version:number }
type Execution = { id:string; plan_id:string; status:string; adapter:string; output:string }

const API = import.meta.env.VITE_API_URL || '/api/v1'

async function api<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(`${API}${path}`, {...options, credentials:'include'})
  const body = await response.json()
  if (!response.ok) throw new Error(body.error?.message || 'Request failed')
  return body.data as T
}

function App() {
  const [summary,setSummary] = useState<Summary>({resources:0,active_findings:0,pending_approvals:0,environments:1})
  const [resources,setResources] = useState<Resource[]>([])
  const [findings,setFindings] = useState<Finding[]>([])
  const [message,setMessage] = useState('')
  const [name,setName] = useState('')
  const [hostname,setHostname] = useState('')
  const [address,setAddress] = useState('')
  const [authChecked,setAuthChecked] = useState(false)
  const [authUser,setAuthUser] = useState<AuthUser|null>(null)
  const [email,setEmail] = useState('admin@bricklayer.local')
  const [password,setPassword] = useState('bricklayer')
  const [agents,setAgents] = useState<Agent[]>([])
  const [jobs,setJobs] = useState<DiscoveryJob[]>([])
  const [enrollmentToken,setEnrollmentToken] = useState('')
  const [knownHostKey,setKnownHostKey] = useState('')
  const [policies,setPolicies] = useState<Policy[]>([])
  const [baselines,setBaselines] = useState<Baseline[]>([])
  const [plans,setPlans] = useState<RemediationPlan[]>([])
  const [executions,setExecutions] = useState<Execution[]>([])

  const login = async (event: React.FormEvent) => {
    event.preventDefault()
    try {
      const user=await api<AuthUser>('/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email,password})})
      setAuthUser(user); setPassword(''); setMessage('')
      await refresh()
    } catch(error){setMessage(error instanceof Error?error.message:'Login failed')}
  }

  const logout = async () => {
    await api('/auth/logout',{method:'POST'})
    setAuthUser(null)
  }

  const refresh = async () => {
    const [nextSummary,nextResources,nextFindings,nextAgents,nextJobs,nextPolicies,nextBaselines,nextPlans,nextExecutions] = await Promise.all([
      api<Summary>('/dashboard/summary'),
      api<Resource[]>('/resources'),
      api<Finding[]>('/findings'),
      api<Agent[]>('/agents'),
      api<DiscoveryJob[]>('/discovery/jobs'),
      api<Policy[]>('/policies'),
      api<Baseline[]>('/baselines'),
      api<RemediationPlan[]>('/remediation-plans'),
      api<Execution[]>('/executions'),
    ])
    setSummary(nextSummary); setResources(nextResources); setFindings(nextFindings); setAgents(nextAgents); setJobs(nextJobs); setPolicies(nextPolicies); setBaselines(nextBaselines); setPlans(nextPlans); setExecutions(nextExecutions)
  }
  useEffect(()=>{
    api<AuthUser>('/auth/me')
      .then(user=>{setAuthUser(user); setAuthChecked(true); refresh().catch(()=>setMessage('API unavailable'))})
      .catch(()=>{setAuthUser(null); setAuthChecked(true)})
  },[])

  const onboard = async (event: React.FormEvent) => {
    event.preventDefault()
    try {
      await api<{id:string}>('/discovery/ssh',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name,hostname,address,environment_id:'00000000-0000-0000-0000-000000000002',port:22,username:'bricklayer-discovery',credential_reference:'credential:discovery-default',known_host_key:knownHostKey})})
      setName(''); setHostname(''); setAddress(''); setKnownHostKey(''); setMessage('Server onboarded')
      await refresh()
    } catch (error){setMessage(error instanceof Error?error.message:'Onboarding failed')}
  }

  const evaluate = async (resourceId:string) => {
    try {
      await api<unknown>('/policies/evaluate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({resource_id:resourceId})})
      setMessage('Policy evaluation complete'); await refresh()
    } catch(error){setMessage(error instanceof Error?error.message:'Evaluation failed')}
  }

  const createEnrollmentToken = async () => {
    try {
      const enrollment=await api<{token:string}>('/agents/enrollment-tokens',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({environment_id:'00000000-0000-0000-0000-000000000002',expires_in_seconds:3600})})
      setEnrollmentToken(enrollment.token)
      setMessage('One-time agent enrollment token created')
    } catch(error){setMessage(error instanceof Error?error.message:'Unable to create enrollment token')}
  }

  const acknowledgeFinding = async (findingId:string) => {
    try {
      await api(`/findings/${findingId}`,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({status:'acknowledged',assignment:'platform-team'})})
      setMessage('Finding acknowledged'); await refresh()
    } catch(error){setMessage(error instanceof Error?error.message:'Unable to acknowledge finding')}
  }

  const remediate = async (findingId:string) => {
    try {
      const plan=await api<{id:string;plan_version:number}>(`/findings/${findingId}/remediation-plans`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({adapter:'native',action_type:'ssh.disable_password_authentication',parameters:{target:'/etc/ssh/sshd_config',setting:'PasswordAuthentication',value:'no'},expected_outcome:{setting:'PasswordAuthentication',value:'no'}})})
      setMessage(`Remediation plan ${plan.id} created. Approve it in a separate approver session, then execute it.`)
      await refresh()
    } catch(error){setMessage(error instanceof Error?error.message:'Remediation failed')}
  }

  if (!authChecked) {
    return <div className="login-screen"><div className="login-card"><p className="eyebrow">Bricklayer</p><h1>Checking session</h1></div></div>
  }

  if (!authUser) {
    return (
      <div className="login-screen">
        <div className="login-card">
          <div className="brand login-brand"><span>B</span><strong>Bricklayer</strong></div>
          <p className="eyebrow">Self-hosted operations</p>
          <h1>Sign in</h1>
          {message && <div className="notice">{message}</div>}
          <form onSubmit={login}>
            <label>Email<input type="email" value={email} onChange={e=>setEmail(e.target.value)} required /></label>
            <label>Password<input type="password" value={password} onChange={e=>setPassword(e.target.value)} required /></label>
            <button className="primary" type="submit">Sign in</button>
          </form>
          <small>Default development credentials are configured during first startup.</small>
        </div>
      </div>
    )
  }

  return (
    <div className="app-shell">
      <aside>
        <div className="brand"><span>B</span><strong>Bricklayer</strong></div>
        <nav><button className="active">Overview</button><button>Infrastructure</button><button>Findings</button><button>Remediation</button></nav>
      </aside>
      <main>
        <header><div><p className="eyebrow">Operations intelligence</p><h1>Infrastructure posture</h1></div><div className="header-actions"><span className="live-dot">Control plane live</span><button className="profile" onClick={logout}>{authUser.display_name || authUser.email} · Sign out</button></div></header>
        {message && <div className="notice">{message}</div>}
        <section className="metrics">
          <article><span>Resources</span><strong>{summary.resources}</strong><small>Across {summary.environments} environment</small></article>
          <article><span>Active findings</span><strong>{summary.active_findings}</strong><small>Require attention</small></article>
          <article><span>Pending approvals</span><strong>{summary.pending_approvals}</strong><small>Production changes</small></article>
        </section>
        <section className="grid">
          <article className="panel">
            <div className="panel-title"><div><p className="eyebrow">Discovery</p><h2>Onboard SSH server</h2></div></div>
            <form onSubmit={onboard}>
              <label>Server name<input value={name} onChange={e=>setName(e.target.value)} placeholder="app-server-01" required /></label>
              <label>Hostname<input value={hostname} onChange={e=>setHostname(e.target.value)} placeholder="app.example.internal" required /></label>
              <label>Address<input value={address} onChange={e=>setAddress(e.target.value)} placeholder="10.0.0.10" required /></label>
              <label>Verified known-host key<input value={knownHostKey} onChange={e=>setKnownHostKey(e.target.value)} placeholder="ssh-ed25519 AAAA..." required /></label>
              <button className="primary" type="submit">Register server</button>
            </form>
          </article>
          <article className="panel">
            <div className="panel-title"><div><p className="eyebrow">Discovery</p><h2>Agent enrollment</h2></div></div>
            <button className="primary" type="button" onClick={createEnrollmentToken}>Create one-time token</button>
            {enrollmentToken && <div className="token-box"><span>Enrollment token</span><code>{enrollmentToken}</code></div>}
            {agents.length===0?<p className="empty">No enrolled agents.</p>:agents.map(agent=><div className="resource" key={agent.id}><div><strong>{agent.name}</strong><small>{agent.status} · {agent.agent_version}</small></div></div>)}
          </article>
          <article className="panel">
            <div className="panel-title"><div><p className="eyebrow">Inventory</p><h2>Resources</h2></div></div>
            {resources.length===0?<p className="empty">No resources have been discovered.</p>:resources.map(resource=><div className="resource" key={resource.id}><div><strong>{resource.name}</strong><small>{resource.hostname} · {resource.address}</small></div><button onClick={()=>evaluate(resource.id)}>Evaluate</button></div>)}
          </article>
        </section>
        <section className="grid">
          <article className="panel">
            <div className="panel-title"><div><p className="eyebrow">Controlled change</p><h2>Remediation plans</h2></div></div>
            {plans.length===0?<p className="empty">No remediation plans.</p>:plans.map(plan=><div className="resource" key={plan.id}><div><strong>{plan.action_type}</strong><small>{plan.adapter} · v{plan.plan_version} · {plan.status}</small></div></div>)}
          </article>
          <article className="panel">
            <div className="panel-title"><div><p className="eyebrow">Execution history</p><h2>Executions</h2></div></div>
            {executions.length===0?<p className="empty">No executions.</p>:executions.map(execution=><div className="resource" key={execution.id}><div><strong>{execution.status}</strong><small>{execution.adapter} · {execution.output}</small></div></div>)}
          </article>
        </section>
        <section className="panel findings">
          <div className="panel-title"><div><p className="eyebrow">Security posture</p><h2>Findings</h2></div></div>
          {findings.length===0?<p className="empty">No active findings.</p>:findings.map(finding=><div className="finding" key={finding.id}><span className={`severity ${finding.severity}`}>{finding.severity}</span><div><strong>{finding.title}</strong><small>{finding.status} · {finding.category || 'security'} · {finding.evidence?.observed ?? 'evidence available'}</small></div>{finding.status==='active'&&<><button onClick={()=>acknowledgeFinding(finding.id)}>Acknowledge</button><button onClick={()=>remediate(finding.id)}>Create & approve remediation</button></>}</div>)}
        </section>
        <section className="panel findings">
          <div className="panel-title"><div><p className="eyebrow">Discovery queue</p><h2>Jobs</h2></div></div>
          {jobs.length===0?<p className="empty">No discovery jobs.</p>:jobs.map(job=><div className="resource" key={job.id}><div><strong>{job.discovery_method.toUpperCase()} discovery</strong><small>{job.status} · {job.id}</small></div></div>)}
        </section>
        <section className="grid">
          <article className="panel">
            <div className="panel-title"><div><p className="eyebrow">Assessment</p><h2>Policies</h2></div></div>
            {policies.length===0?<p className="empty">No policies configured.</p>:policies.map(policy=><div className="resource" key={policy.id}><div><strong>{policy.name}</strong><small>{policy.severity} · {policy.category} · {policy.status}</small></div></div>)}
          </article>
          <article className="panel">
            <div className="panel-title"><div><p className="eyebrow">Expected state</p><h2>Baselines</h2></div></div>
            {baselines.length===0?<p className="empty">No baselines configured.</p>:baselines.map(baseline=><div className="resource" key={baseline.id}><div><strong>{baseline.name}</strong><small>{baseline.status} · {Object.entries(baseline.state || {}).map(([key,value])=>`${key}=${value}`).join(', ')}</small></div></div>)}
          </article>
        </section>
      </main>
    </div>
  )
}

export default App
