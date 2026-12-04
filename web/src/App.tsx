import { useEffect, useState } from 'react'
import './App.css'

type Resource = {
  id: string; environment_id: string; environment_name: string; name: string
  hostname: string; address: string; status: string; last_discovery: string
  discovery_method: string; operating_system: string; os_version: string
}
type ResourcePage = { items: Resource[]; total: number; page: number; page_size: number }
type Observation = { id: string; type: string; key: string; value: unknown; source: string; observed_at: string }
type Finding = { id: string; resource_id: string; title: string; severity: string; status: string; category?: string; evidence: Record<string,string> }
type DashboardBreakdown = { id?: string; name: string; count: number }
type Summary = {
  resources: number; online_resources: number; recently_seen_resources: number
  active_findings: number; resources_with_active_findings: number; pending_approvals: number; environments: number
  resources_by_environment: DashboardBreakdown[]; resources_by_os: DashboardBreakdown[]
  resources_by_discovery_method: DashboardBreakdown[]; recently_discovered: Resource[]
}
type AuthUser = { id:string; email:string; display_name:string; organisation_id:string; role:string }
type OrganisationMember = { id:string; email:string; display_name:string; role:string }
type Environment = { id:string; name:string; slug:string; environment_type:string }
type Agent = { id:string; name:string; agent_version:string; status:string; last_seen_at:string; resource_id:string }
type DiscoveryJob = { id:string; discovery_method:string; status:string; resource_id?:string; error_summary?:string; created_at:string }
type Policy = { id:string; name:string; description:string; category:string; severity:string; status:string }
type Baseline = { id:string; name:string; description:string; resource_type:string; environment_id?:string; state:Record<string,string>; status:string }
type Evaluation = { results:Array<{kind:string;status:string}> }
type RemediationPlan = { id:string; finding_id:string; resource_id:string; creator:string; adapter:string; action_type:string; status:string; plan_version:number; expires_at:string }
type Execution = { id:string; plan_id:string; status:string; adapter:string; output:string }
type AnsibleAdapter = { id:string; name:string; playbook_path:string; verification_playbook_path:string; runtime_path:string; timeout_seconds:number; active:boolean }
type AuditEvent = { id:string; actor:string; action:string; target_type:string; target_id:string; correlation_id:string; metadata:unknown; created_at:string }

const API = import.meta.env.VITE_API_URL || '/api/v1'

async function api<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(`${API}${path}`, {...options, credentials:'include'})
  const body = await response.json()
  if (!response.ok) throw new Error(body.error?.message || 'Request failed')
  return body.data as T
}

function isStringRecord(value: unknown): value is Record<string,string> {
  return typeof value==='object' && value!==null && !Array.isArray(value) &&
    Object.values(value).every(item=>typeof item==='string')
}

function formatObservation(value: unknown): string {
  if (typeof value==='string') return value
  return JSON.stringify(value) ?? String(value)
}

function isResourceStale(lastDiscovery: string): boolean {
  const timestamp=Date.parse(lastDiscovery)
  return Number.isFinite(timestamp) && Date.now()-timestamp>24*60*60*1000
}

function App() {
  const [summary,setSummary] = useState<Summary>({
    resources:0,online_resources:0,recently_seen_resources:0,active_findings:0,
    resources_with_active_findings:0,pending_approvals:0,environments:0,
    resources_by_environment:[],resources_by_os:[],resources_by_discovery_method:[],recently_discovered:[],
  })
  const [resources,setResources] = useState<Resource[]>([])
  const [resourceTotal,setResourceTotal] = useState(0)
  const [resourcePage,setResourcePage] = useState(1)
  const [resourceSearch,setResourceSearch] = useState('')
  const [resourceStatus,setResourceStatus] = useState('')
  const [resourceEnvironment,setResourceEnvironment] = useState('')
  const [resourceLoading,setResourceLoading] = useState(false)
  const [selectedResource,setSelectedResource] = useState<Resource|null>(null)
  const [resourceObservations,setResourceObservations] = useState<Observation[]>([])
  const [resourceDetailTab,setResourceDetailTab] = useState<'overview'|'observations'|'findings'>('overview')
  const [findings,setFindings] = useState<Finding[]>([])
  const [message,setMessage] = useState('')
  const [name,setName] = useState('')
  const [hostname,setHostname] = useState('')
  const [address,setAddress] = useState('')
  const [authChecked,setAuthChecked] = useState(false)
  const [authUser,setAuthUser] = useState<AuthUser|null>(null)
  const [email,setEmail] = useState('')
  const [password,setPassword] = useState('')
  const [agents,setAgents] = useState<Agent[]>([])
  const [environments,setEnvironments] = useState<Environment[]>([])
  const [selectedEnvironment,setSelectedEnvironment] = useState('')
  const [environmentName,setEnvironmentName] = useState('')
  const [environmentSlug,setEnvironmentSlug] = useState('')
  const [environmentType,setEnvironmentType] = useState('production')
  const [baselineName,setBaselineName] = useState('')
  const [baselineDescription,setBaselineDescription] = useState('')
  const [baselineEnvironment,setBaselineEnvironment] = useState('')
  const [baselineState,setBaselineState] = useState('{\n  "PasswordAuthentication": "no",\n  "PermitRootLogin": "no"\n}')
  const [jobs,setJobs] = useState<DiscoveryJob[]>([])
  const [enrollmentToken,setEnrollmentToken] = useState('')
  const [knownHostKey,setKnownHostKey] = useState('')
  const [sshUsername,setSshUsername] = useState('bricklayer-discovery')
  const [sshPort,setSshPort] = useState('22')
  const [sshAuthMethod,setSshAuthMethod] = useState<'password'|'private_key'>('password')
  const [sshPassword,setSshPassword] = useState('')
  const [sshPrivateKey,setSshPrivateKey] = useState('')
  const [sshPassphrase,setSshPassphrase] = useState('')
  const [policies,setPolicies] = useState<Policy[]>([])
  const [baselines,setBaselines] = useState<Baseline[]>([])
  const [plans,setPlans] = useState<RemediationPlan[]>([])
  const [executions,setExecutions] = useState<Execution[]>([])
  const [ansibleAdapters,setAnsibleAdapters] = useState<AnsibleAdapter[]>([])
  const [selectedAnsibleAdapter,setSelectedAnsibleAdapter] = useState('')
  const [ansibleAdapterName,setAnsibleAdapterName] = useState('')
  const [ansiblePlaybookPath,setAnsiblePlaybookPath] = useState('/opt/bricklayer/playbooks/ssh-disable-password-auth.yml')
  const [ansibleVerificationPath,setAnsibleVerificationPath] = useState('/opt/bricklayer/playbooks/ssh-disable-password-auth.verify.yml')
  const [ansibleRuntimePath,setAnsibleRuntimePath] = useState('')
  const [ansibleTimeout,setAnsibleTimeout] = useState('300')
  const [members,setMembers] = useState<OrganisationMember[]>([])
  const [memberEmail,setMemberEmail] = useState('')
  const [memberRole,setMemberRole] = useState('operator')
  const [memberRoleSelections,setMemberRoleSelections] = useState<Record<string,string>>({})
  const [issuedInvite,setIssuedInvite] = useState<{email:string;role:string;token:string;expires_at:string}|null>(null)
  const [acceptInviteMode,setAcceptInviteMode] = useState(false)
  const [inviteToken,setInviteToken] = useState('')
  const [inviteDisplayName,setInviteDisplayName] = useState('')
  const [invitePassword,setInvitePassword] = useState('')
  const [auditEvents,setAuditEvents] = useState<AuditEvent[]>([])
  const [auditSearch,setAuditSearch] = useState('')
  const [executionKeys,setExecutionKeys] = useState<Record<string,string>>({})

  const loadResources = async (page=resourcePage) => {
    const params=new URLSearchParams({page:String(page),page_size:'10'})
    if(resourceSearch.trim()) params.set('search',resourceSearch.trim())
    if(resourceStatus) params.set('status',resourceStatus)
    if(resourceEnvironment) params.set('environment_id',resourceEnvironment)
    setResourceLoading(true)
    try {
      const result=await api<ResourcePage>(`/resources?${params.toString()}`)
      setResources(result.items)
      setResourceTotal(result.total)
      setResourcePage(result.page)
    } finally {setResourceLoading(false)}
  }

  const login = async (event: React.FormEvent) => {
    event.preventDefault()
    try {
      const user=await api<AuthUser>('/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email,password})})
      setAuthUser(user); setPassword(''); setMessage('')
      await refresh(user.organisation_id)
    } catch(error){setMessage(error instanceof Error?error.message:'Login failed')}
  }

  const logout = async () => {
    await api('/auth/logout',{method:'POST'})
    setAuthUser(null)
    setMembers([])
    setMemberRoleSelections({})
  }

  const refresh = async (organisationID=authUser?.organisation_id) => {
    if(!organisationID) throw new Error('An organisation is required to refresh data')
    const [nextSummary,nextFindings,nextAgents,nextJobs,nextPolicies,nextBaselines,nextPlans,nextExecutions,nextEnvironments,nextAuditEvents,nextAnsibleAdapters,nextMembers] = await Promise.all([
      api<Summary>('/dashboard/summary'),
      api<Finding[]>('/findings'),
      api<Agent[]>('/agents'),
      api<DiscoveryJob[]>('/discovery/jobs'),
      api<Policy[]>('/policies'),
      api<Baseline[]>('/baselines'),
      api<RemediationPlan[]>('/remediation-plans'),
      api<Execution[]>('/executions'),
      api<Environment[]>('/environments'),
      api<AuditEvent[]>('/audit-events'),
      api<AnsibleAdapter[]>('/ansible/adapters'),
      api<OrganisationMember[]>(`/organisations/${organisationID}/members`),
    ])
    setSummary(nextSummary); setFindings(nextFindings); setAgents(nextAgents); setJobs(nextJobs); setPolicies(nextPolicies); setBaselines(nextBaselines); setPlans(nextPlans); setExecutions(nextExecutions)
    setAuditEvents(nextAuditEvents)
    setAnsibleAdapters(nextAnsibleAdapters)
    setMembers(nextMembers)
    setMemberRoleSelections(Object.fromEntries(nextMembers.map(member=>[member.id,member.role])))
    setSelectedAnsibleAdapter(current=>nextAnsibleAdapters.some(adapter=>adapter.id===current&&adapter.active)?current:(nextAnsibleAdapters.find(adapter=>adapter.active)?.id ?? ''))
    setEnvironments(nextEnvironments)
    setSelectedEnvironment(current=>nextEnvironments.some(environment=>environment.id===current)?current:(nextEnvironments[0]?.id ?? ''))
    await loadResources(resourcePage)
  }
  useEffect(()=>{
    api<AuthUser>('/auth/me')
      .then(user=>{setAuthUser(user); setAuthChecked(true); refresh(user.organisation_id).catch(()=>setMessage('API unavailable'))})
      .catch(()=>{setAuthUser(null); setAuthChecked(true)})
  },[])

  const onboard = async (event: React.FormEvent) => {
    event.preventDefault()
    try {
      const credential=sshAuthMethod==='password'?{password:sshPassword}:{private_key:sshPrivateKey,passphrase:sshPassphrase}
      const result=await api<{id:string;resource_id:string;status:string}>('/discovery/ssh',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name,hostname,address,environment_id:selectedEnvironment,port:Number(sshPort),username:sshUsername,known_host_key:knownHostKey,...credential})})
      setName(''); setHostname(''); setAddress(''); setKnownHostKey('')
      setMessage(`SSH discovery ${result.status}. Resource ${result.resource_id} added to inventory.`)
      await refresh()
    } catch (error){
      let errorMessage=error instanceof Error?error.message:'Onboarding failed'
      try {await refresh()} catch(refreshError){errorMessage+=`; refresh failed: ${refreshError instanceof Error?refreshError.message:'unknown error'}`}
      setMessage(errorMessage)
    }
    finally {setSshPassword(''); setSshPrivateKey(''); setSshPassphrase('')}
  }

  const createEnvironment = async (event: React.FormEvent) => {
    event.preventDefault()
    try {
      await api<Environment>('/environments',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:environmentName,slug:environmentSlug,environment_type:environmentType})})
      setEnvironmentName(''); setEnvironmentSlug('')
      setMessage('Environment created')
      await refresh()
    } catch(error){setMessage(error instanceof Error?error.message:'Unable to create environment')}
  }

  const evaluate = async (resourceId:string) => {
    try {
      const evaluation=await api<Evaluation>('/policies/evaluate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({resource_id:resourceId})})
      const findingCount=evaluation.results.filter(result=>result.status==='finding').length
      const inconclusiveCount=evaluation.results.filter(result=>result.status==='inconclusive').length
      setMessage(`Evaluation complete: ${findingCount} finding(s), ${inconclusiveCount} inconclusive check(s).`)
      await refresh()
    } catch(error){setMessage(error instanceof Error?error.message:'Evaluation failed')}
  }

  const openResource = async (resourceId:string) => {
    try {
      const [resource,observations]=await Promise.all([
        api<Resource>(`/resources/${resourceId}`),
        api<Observation[]>(`/resources/${resourceId}/observations`),
      ])
      setSelectedResource(resource)
      setResourceObservations(observations)
      setResourceDetailTab('overview')
    } catch(error){setMessage(error instanceof Error?error.message:'Unable to load resource details')}
  }

  const filterResources = (event:React.FormEvent) => {
    event.preventDefault()
    setResourcePage(1)
    loadResources(1).catch(error=>setMessage(error instanceof Error?error.message:'Unable to load resources'))
  }

  const createBaseline = async (event:React.FormEvent) => {
    event.preventDefault()
    let parsedState:unknown
    try {parsedState=JSON.parse(baselineState)} catch {setMessage('Baseline state must be valid JSON');return}
    if(!isStringRecord(parsedState) || Object.keys(parsedState).length===0){
      setMessage('Baseline state must be a non-empty JSON object with string values')
      return
    }

    try {
      await api<Baseline>('/baselines',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
        name:baselineName,
        description:baselineDescription,
        resource_type:'linux_server',
        environment_id:baselineEnvironment,
        state:parsedState,
      })})
      setBaselineName('')
      setBaselineDescription('')
      setMessage('Baseline created and included in resource evaluation')
      await refresh()
    } catch(error){setMessage(error instanceof Error?error.message:'Unable to create baseline')}
  }

  const registerAnsibleAdapter = async (event: React.FormEvent) => {
    event.preventDefault()
    try {
    await api<AnsibleAdapter>('/ansible/adapters',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
      name:ansibleAdapterName,
      playbook_path:ansiblePlaybookPath,
      verification_playbook_path:ansibleVerificationPath,
      runtime_path:ansibleRuntimePath,
      timeout_seconds:Number(ansibleTimeout),
    })})
    setAnsibleAdapterName('')
    setMessage('Ansible playbooks registered')
    await refresh()
    } catch(error){setMessage(error instanceof Error?error.message:'Unable to register Ansible playbooks')}
  }

  const addOrganisationMember = async (event:React.FormEvent) => {
    event.preventDefault()
    if(!authUser) return
    try {
      const result=await api<{email:string;role:string;token?:string;expires_at?:string}>(`/organisations/${authUser.organisation_id}/members`,{
        method:'POST',
        headers:{'Content-Type':'application/json'},
        body:JSON.stringify({email:memberEmail,role:memberRole}),
      })
      setMemberEmail('')
      if(result.token&&result.expires_at){
        setIssuedInvite({email:result.email,role:result.role,token:result.token,expires_at:result.expires_at})
        setMessage('Invitation created. Copy the one-time token and share it through your trusted channel.')
      } else {
        setIssuedInvite(null)
        setMessage(`Added ${result.email} as ${result.role}`)
      }
      await refresh(authUser.organisation_id)
    } catch(error){setMessage(error instanceof Error?error.message:'Unable to add organisation member')}
  }

  const updateMemberRole = async (member:OrganisationMember) => {
    if(!authUser) return
    const role=memberRoleSelections[member.id] ?? member.role
    try {
      await api(`/organisations/${authUser.organisation_id}/members/${member.id}`,{
        method:'PATCH',
        headers:{'Content-Type':'application/json'},
        body:JSON.stringify({role}),
      })
      setMessage(`Updated ${member.email} to ${role}`)
      await refresh(authUser.organisation_id)
    } catch(error){setMessage(error instanceof Error?error.message:'Unable to update member role')}
  }

  const acceptInvitation = async (event:React.FormEvent) => {
    event.preventDefault()
    try {
      const user=await api<AuthUser>('/auth/accept-invite',{
        method:'POST',
        headers:{'Content-Type':'application/json'},
        body:JSON.stringify({token:inviteToken,display_name:inviteDisplayName,password:invitePassword}),
      })
      setAuthUser(user)
      setAuthChecked(true)
      setInviteToken('')
      setInviteDisplayName('')
      setInvitePassword('')
      setMessage('Invitation accepted')
      await refresh(user.organisation_id)
    } catch(error){setMessage(error instanceof Error?error.message:'Unable to accept invitation')}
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

  const remediate = async (findingId:string,ansibleAdapterId?:string) => {
    const ansible=Boolean(ansibleAdapterId)
    try {
      const payload=ansible
        ?{adapter:'ansible',action_type:'ansible.playbook',parameters:{adapter_id:ansibleAdapterId},expected_outcome:{value:'no'}}
        :{adapter:'native',action_type:'ssh.disable_password_authentication',parameters:{target:'/etc/ssh/sshd_config',setting:'PasswordAuthentication',value:'no'},expected_outcome:{setting:'PasswordAuthentication',value:'no'}}
      const plan=await api<{id:string;plan_version:number}>(`/findings/${findingId}/remediation-plans`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)})
      setMessage(`Remediation plan ${plan.id} created. Approve it in a separate approver session, then execute it.`)
      await refresh()
    } catch(error){setMessage(error instanceof Error?error.message:'Remediation failed')}
  }

  const reviewPlan = async (plan:RemediationPlan,decision:'approve'|'reject') => {
    try {
      const decisionLabel=decision==='approve'?'Approved':'Rejected'
      await api(`/remediation-plans/${plan.id}/${decision}`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({plan_version:plan.plan_version,comment:`${decisionLabel} in Bricklayer`})})
      setMessage(`Plan ${decisionLabel.toLowerCase()}`)
      await refresh()
    } catch(error){setMessage(error instanceof Error?error.message:`Unable to ${decision} plan`)}
  }

  const executePlan = async (plan:RemediationPlan) => {
    const key=executionKeys[plan.id] || crypto.randomUUID()
    setExecutionKeys(current=>({...current,[plan.id]:key}))
    try {
      await api(`/remediation-plans/${plan.id}/execute`,{method:'POST',headers:{'Content-Type':'application/json','Idempotency-Key':key},body:JSON.stringify({plan_version:plan.plan_version})})
      setMessage('Approved remediation queued for the enrolled agent')
      await refresh()
    } catch(error){setMessage(error instanceof Error?error.message:'Unable to queue remediation')}
  }

  const navigateTo = (section:string) => document.getElementById(section)?.scrollIntoView({behavior:'smooth',block:'start'})
  const selectedResourceFindings=selectedResource?findings.filter(finding=>finding.resource_id===selectedResource.id):[]
  const dashboardBreakdowns:{title:string;items:DashboardBreakdown[]}[]=[
    {title:'Resources by environment',items:summary.resources_by_environment},
    {title:'Resources by operating system',items:summary.resources_by_os},
    {title:'Resources by discovery method',items:summary.resources_by_discovery_method},
  ]
  const activeAnsibleAdapters=ansibleAdapters.filter(adapter=>adapter.active)
  const canCreateRemediation=['owner','administrator','operator','admin'].includes(authUser?.role ?? '')
  const canManageMembers=['owner','administrator','admin'].includes(authUser?.role ?? '')
  const memberRoles=authUser?.role==='owner'
    ?['owner','administrator','operator','approver','viewer']
    :['administrator','operator','approver','viewer']
  const auditQuery=auditSearch.trim().toLowerCase()
  const visibleAuditEvents=auditEvents.filter(event=>!auditQuery||
    [event.actor,event.action,event.target_type,event.target_id,event.correlation_id,formatObservation(event.metadata)]
      .some(value=>value.toLowerCase().includes(auditQuery)))

  if (!authChecked) {
    return <div className="login-screen"><div className="login-card"><p className="eyebrow">Bricklayer</p><h1>Checking session</h1></div></div>
  }

  if (!authUser) {
    return (
      <div className="login-screen">
        <div className="login-card">
          <div className="brand login-brand"><span>B</span><strong>Bricklayer</strong></div>
          <p className="eyebrow">Self-hosted operations</p>
          <h1>{acceptInviteMode?'Accept invitation':'Sign in'}</h1>
          {message && <div className="notice">{message}</div>}
          {acceptInviteMode?<form onSubmit={acceptInvitation}>
            <label>One-time invitation token<input value={inviteToken} onChange={event=>setInviteToken(event.target.value)} autoComplete="off" required /></label>
            <label>Display name<input value={inviteDisplayName} onChange={event=>setInviteDisplayName(event.target.value)} maxLength={120} required /></label>
            <label>Password (16–72 bytes)<input type="password" value={invitePassword} onChange={event=>setInvitePassword(event.target.value)} minLength={16} maxLength={72} autoComplete="new-password" required /></label>
            <button className="primary" type="submit">Accept invitation</button>
            <button type="button" onClick={()=>{setAcceptInviteMode(false);setMessage('')}}>Back to sign in</button>
          </form>:<>
            <form onSubmit={login}>
              <label>Email<input type="email" value={email} onChange={e=>setEmail(e.target.value)} required /></label>
              <label>Password<input type="password" value={password} onChange={e=>setPassword(e.target.value)} required /></label>
              <button className="primary" type="submit">Sign in</button>
            </form>
            <button type="button" onClick={()=>{setAcceptInviteMode(true);setMessage('')}}>Accept an invitation</button>
            <small>Sign in with your organisation account or accept a one-time invitation token.</small>
          </>}
        </div>
      </div>
    )
  }

  return (
    <div className="app-shell">
      <aside>
        <div className="brand"><span>B</span><strong>Bricklayer</strong></div>
        <nav><button onClick={()=>navigateTo('overview')}>Overview</button><button onClick={()=>navigateTo('infrastructure')}>Infrastructure</button><button onClick={()=>navigateTo('findings')}>Findings</button><button onClick={()=>navigateTo('remediation')}>Remediation</button>{canManageMembers&&<button onClick={()=>navigateTo('team')}>Team access</button>}<button onClick={()=>navigateTo('audit')}>Audit history</button></nav>
      </aside>
      <main id="overview">
        <header><div><p className="eyebrow">Operations intelligence</p><h1>Infrastructure posture</h1></div><div className="header-actions"><span className="live-dot">Control plane live</span><button className="profile" onClick={()=>refresh().catch(error=>setMessage(error instanceof Error?error.message:'Unable to refresh data'))}>Refresh data</button><button className="profile" onClick={logout}>{authUser.display_name || authUser.email} · Sign out</button></div></header>
        {message && <div className="notice">{message}</div>}
        <section className="metrics dashboard-metrics">
          <article><span>Total resources</span><strong>{summary.resources}</strong><small>Across {summary.environments} environments</small></article>
          <article><span>Online</span><strong>{summary.online_resources}</strong><small>Healthy and seen in the last 5 minutes</small></article>
          <article><span>Seen in 24 hours</span><strong>{summary.recently_seen_resources}</strong><small>Recently reporting or discovered</small></article>
          <article><span>Active findings</span><strong>{summary.active_findings}</strong><small>Unresolved, excluding accepted risk</small></article>
          <article><span>Resources with findings</span><strong>{summary.resources_with_active_findings}</strong><small>Need operator attention</small></article>
          <article><span>Pending approvals</span><strong>{summary.pending_approvals}</strong><small>Awaiting an approver</small></article>
          <article><span>Environments</span><strong>{summary.environments}</strong><small>In this organisation</small></article>
        </section>
        <section className="dashboard-panels">
          {dashboardBreakdowns.map(breakdown=><article className="panel" key={breakdown.title}>
            <div className="panel-title"><div><p className="eyebrow">Inventory overview</p><h2>{breakdown.title}</h2></div></div>
            {breakdown.items.length===0?<p className="empty">No inventory data yet.</p>:breakdown.items.map(item=><div className="dashboard-distribution" key={item.id||item.name}><span>{item.name}</span><strong>{item.count}</strong></div>)}
          </article>)}
          <article className="panel">
            <div className="panel-title"><div><p className="eyebrow">Latest activity</p><h2>Recently discovered</h2></div></div>
            {summary.recently_discovered.length===0?<p className="empty">No resources have been discovered.</p>:summary.recently_discovered.map(resource=><div className="dashboard-recent-resource" key={resource.id}>
              <div><strong>{resource.name}</strong><small>{resource.environment_name} · {resource.status} · {new Date(resource.last_discovery).toLocaleString()}</small></div>
              <button onClick={()=>openResource(resource.id)}>Details</button>
            </div>)}
          </article>
        </section>
        <section className="grid" id="infrastructure">
          <article className="panel">
            <div className="panel-title"><div><p className="eyebrow">Verified SSH discovery</p><h2>Discover Linux server</h2></div></div>
            <form onSubmit={onboard}>
              <label>Server name<input value={name} onChange={e=>setName(e.target.value)} placeholder="app-server-01" required /></label>
              <label>Hostname<input value={hostname} onChange={e=>setHostname(e.target.value)} placeholder="app.example.internal" required /></label>
              <label>Address<input value={address} onChange={e=>setAddress(e.target.value)} placeholder="10.0.0.10" required /></label>
              <label>SSH port<input type="number" min="1" max="65535" value={sshPort} onChange={e=>setSshPort(e.target.value)} required /></label>
              <label>Environment<select value={selectedEnvironment} onChange={e=>setSelectedEnvironment(e.target.value)} required>{environments.map(environment=><option key={environment.id} value={environment.id}>{environment.name}</option>)}</select></label>
              <label>SSH username<input value={sshUsername} onChange={e=>setSshUsername(e.target.value)} autoComplete="username" required /></label>
              <label>Authentication method<select value={sshAuthMethod} onChange={e=>setSshAuthMethod(e.target.value as 'password'|'private_key')}><option value="password">Password</option><option value="private_key">Private key</option></select></label>
              {sshAuthMethod==='password'?<label>SSH password<input type="password" value={sshPassword} onChange={e=>setSshPassword(e.target.value)} autoComplete="new-password" required /></label>:<><label>Private key<textarea value={sshPrivateKey} onChange={e=>setSshPrivateKey(e.target.value)} rows={5} autoComplete="off" required /></label><label>Private key passphrase (if encrypted)<input type="password" value={sshPassphrase} onChange={e=>setSshPassphrase(e.target.value)} autoComplete="new-password" /></label></>}
              <label>Verified SSH host public key<input value={knownHostKey} onChange={e=>setKnownHostKey(e.target.value)} placeholder="ssh-ed25519 AAAA..." required /></label>
              <small>Credentials are used for this discovery request only and are not stored. Use HTTPS when connecting to a non-local control plane.</small>
              <button className="primary" type="submit" disabled={!selectedEnvironment}>Connect and discover</button>
            </form>
          </article>
          <article className="panel">
            <div className="panel-title"><div><p className="eyebrow">Discovery</p><h2>Agent enrollment</h2></div></div>
            <button className="primary" type="button" onClick={createEnrollmentToken}>Create one-time token</button>
            {enrollmentToken && <div className="token-box"><span>Enrollment token</span><code>{enrollmentToken}</code></div>}
            {agents.length===0?<p className="empty">No enrolled agents.</p>:agents.map(agent=><div className="resource" key={agent.id}><div><strong>{agent.name}</strong><small>{agent.status} · {agent.agent_version}</small></div></div>)}
          </article>
          <article className="panel">
            <div className="panel-title"><div><p className="eyebrow">Configuration</p><h2>Environments</h2></div></div>
            <form onSubmit={createEnvironment}>
              <label>Name<input value={environmentName} onChange={e=>setEnvironmentName(e.target.value)} placeholder="Staging" required /></label>
              <label>Slug<input value={environmentSlug} onChange={e=>setEnvironmentSlug(e.target.value)} placeholder="staging" pattern="[a-z0-9]+(-[a-z0-9]+)*" required /></label>
              <label>Type<select value={environmentType} onChange={e=>setEnvironmentType(e.target.value)}><option value="production">Production</option><option value="staging">Staging</option><option value="development">Development</option></select></label>
              <button className="primary" type="submit">Create environment</button>
            </form>
            {environments.map(environment=><div className="resource" key={environment.id}><div><strong>{environment.name}</strong><small>{environment.environment_type} · {environment.slug}</small></div></div>)}
          </article>
          <article className="panel">
            <div className="panel-title"><div><p className="eyebrow">Inventory</p><h2>Resources</h2></div></div>
            <form className="inventory-filters" onSubmit={filterResources}>
              <label>Search<input value={resourceSearch} onChange={event=>setResourceSearch(event.target.value)} placeholder="Name, hostname, or address" maxLength={100} /></label>
              <label>Environment<select value={resourceEnvironment} onChange={event=>setResourceEnvironment(event.target.value)}><option value="">All environments</option>{environments.map(environment=><option key={environment.id} value={environment.id}>{environment.name}</option>)}</select></label>
              <label>Status<select value={resourceStatus} onChange={event=>setResourceStatus(event.target.value)}><option value="">All statuses</option>{['healthy','stale','degraded','offline','unknown'].map(status=><option key={status} value={status}>{status}</option>)}</select></label>
              <button className="primary" type="submit" disabled={resourceLoading}>{resourceLoading?'Loading…':'Apply filters'}</button>
            </form>
            {resources.length===0?<p className="empty">{resourceLoading?'Loading resources…':'No matching resources.'}</p>:resources.map(resource=><div className="resource" key={resource.id}><div><strong>{resource.name}</strong><small>{resource.hostname || 'Hostname unavailable'} · {resource.address || 'Address unavailable'} · {resource.environment_name || 'Unknown environment'} · {resource.status}{isResourceStale(resource.last_discovery)?' · stale':''}</small><small>{[resource.operating_system,resource.os_version].filter(Boolean).join(' ')}{resource.discovery_method?` · via ${resource.discovery_method}`:''}</small></div><div className="resource-actions"><button onClick={()=>openResource(resource.id)}>Details</button><button onClick={()=>evaluate(resource.id)}>Evaluate</button></div></div>)}
            <div className="inventory-pagination">
              <small>{resourceTotal===0?'0 resources':`${(resourcePage-1)*10+1}–${Math.min(resourcePage*10,resourceTotal)} of ${resourceTotal}`}</small>
              <div><button disabled={resourceLoading||resourcePage<=1} onClick={()=>loadResources(resourcePage-1).catch(error=>setMessage(error instanceof Error?error.message:'Unable to load resources'))}>Previous</button><button disabled={resourceLoading||resourcePage*10>=resourceTotal} onClick={()=>loadResources(resourcePage+1).catch(error=>setMessage(error instanceof Error?error.message:'Unable to load resources'))}>Next</button></div>
            </div>
          </article>
        </section>
        {selectedResource && <section className="panel inventory-detail">
          <div className="panel-title inventory-detail-heading">
            <div><p className="eyebrow">Resource detail</p><h2>{selectedResource.name}</h2><small>{selectedResource.hostname || 'Hostname unavailable'} · {selectedResource.environment_name || 'Unknown environment'}</small></div>
            <button onClick={()=>setSelectedResource(null)}>Close</button>
          </div>
          <div className="inventory-tabs" role="tablist" aria-label="Resource detail">
            {(['overview','observations','findings'] as const).map(tab=><button key={tab} role="tab" aria-selected={resourceDetailTab===tab} className={resourceDetailTab===tab?'selected':''} onClick={()=>setResourceDetailTab(tab)}>{tab}</button>)}
          </div>
          {resourceDetailTab==='overview' && <div className="inventory-facts">
            <div><span>Status</span><strong>{selectedResource.status}{isResourceStale(selectedResource.last_discovery)?' · stale':''}</strong></div>
            <div><span>Operating system</span><strong>{[selectedResource.operating_system,selectedResource.os_version].filter(Boolean).join(' ') || 'Not observed'}</strong></div>
            <div><span>Address</span><strong>{selectedResource.address || 'Not reported'}</strong></div>
            <div><span>Discovery</span><strong>{selectedResource.discovery_method || 'Unknown'} · {new Date(selectedResource.last_discovery).toLocaleString()}</strong></div>
            <div><span>Observation count</span><strong>{resourceObservations.length}</strong></div>
          </div>}
          {resourceDetailTab==='observations' && (resourceObservations.length===0?<p className="empty">No observations are available for this resource.</p>:<div className="observation-list">{resourceObservations.map(observation=><div className="observation-row" key={observation.id}><div><strong>{observation.type} · {observation.key}</strong><small>{observation.source} · {new Date(observation.observed_at).toLocaleString()}</small></div><code>{formatObservation(observation.value)}</code></div>)}</div>)}
          {resourceDetailTab==='findings' && (selectedResourceFindings.length===0?<p className="empty">No findings are associated with this resource.</p>:selectedResourceFindings.map(finding=><div className="finding" key={finding.id}><span className={`severity ${finding.severity}`}>{finding.severity}</span><div><strong>{finding.title}</strong><small>{finding.status} · {finding.category || 'security'}</small></div><button onClick={()=>navigateTo('findings')}>Open findings</button></div>))}
        </section>}
        <section className="grid" id="remediation">
          <article className="panel">
            <div className="panel-title"><div><p className="eyebrow">Controlled change</p><h2>Remediation plans</h2></div></div>
            {plans.length===0?<p className="empty">No remediation plans.</p>:plans.map(plan=><div className="resource" key={plan.id}><div><strong>{plan.action_type}</strong><small>{plan.adapter} · v{plan.plan_version} · {plan.status} · created by {plan.creator || 'unknown'}</small></div>{plan.status==='awaiting_approval'&&plan.creator!==authUser.email&&<><button onClick={()=>reviewPlan(plan,'approve')}>Approve</button><button onClick={()=>reviewPlan(plan,'reject')}>Reject</button></>}{plan.status==='approved'&&<button onClick={()=>executePlan(plan)}>Queue execution</button>}</div>)}
          </article>
          <article className="panel">
            <div className="panel-title"><div><p className="eyebrow">Execution history</p><h2>Executions</h2></div></div>
            {executions.length===0?<p className="empty">No executions.</p>:executions.map(execution=><div className="resource" key={execution.id}><div><strong>{execution.status}</strong><small>{execution.adapter} · {execution.output}</small></div></div>)}
          </article>
          {(authUser.role==='owner'||authUser.role==='administrator'||authUser.role==='admin')&&<article className="panel">
            <div className="panel-title"><div><p className="eyebrow">Optional integration</p><h2>Ansible playbooks</h2></div></div>
            <form onSubmit={registerAnsibleAdapter}>
              <label>Adapter name<input value={ansibleAdapterName} onChange={event=>setAnsibleAdapterName(event.target.value)} placeholder="SSH hardening" required /></label>
              <label>Remediation playbook path<input value={ansiblePlaybookPath} onChange={event=>setAnsiblePlaybookPath(event.target.value)} required /></label>
              <label>Verification playbook path<input value={ansibleVerificationPath} onChange={event=>setAnsibleVerificationPath(event.target.value)} required /></label>
              <label>Runtime path (optional)<input value={ansibleRuntimePath} onChange={event=>setAnsibleRuntimePath(event.target.value)} placeholder="Use detected ansible-playbook" /></label>
              <label>Timeout (seconds)<input type="number" min="1" max="3600" value={ansibleTimeout} onChange={event=>setAnsibleTimeout(event.target.value)} required /></label>
              <small>Only playbooks under the configured registry directory are allowed. Each remediation needs a separate verifier.</small>
              <button className="primary" type="submit">Register playbooks</button>
            </form>
            {ansibleAdapters.length===0?<p className="empty">No Ansible adapters registered.</p>:ansibleAdapters.map(adapter=><div className="resource" key={adapter.id}><div><strong>{adapter.name}</strong><small>{adapter.active?'active':'inactive'} · {adapter.timeout_seconds}s · {adapter.runtime_path}</small></div></div>)}
          </article>}
        </section>
        {canManageMembers&&<section className="grid" id="team">
          <article className="panel">
            <div className="panel-title"><div><p className="eyebrow">Organisation access</p><h2>Add or invite a member</h2></div></div>
            <form onSubmit={addOrganisationMember}>
              <label>Email<input type="email" value={memberEmail} onChange={event=>setMemberEmail(event.target.value)} autoComplete="email" required /></label>
              <label>Role<select value={memberRole} onChange={event=>setMemberRole(event.target.value)}>{memberRoles.map(role=><option key={role} value={role}>{role}</option>)}</select></label>
              <small>Existing accounts are added immediately. New email addresses receive a one-time invitation token, valid for seven days. Share it through a trusted channel; Bricklayer does not send email.</small>
              <button className="primary" type="submit">Add or invite member</button>
            </form>
            {issuedInvite&&<div className="token-box"><span>One-time invitation for {issuedInvite.email} · {issuedInvite.role} · expires {new Date(issuedInvite.expires_at).toLocaleString()}</span><code>{issuedInvite.token}</code><small>This token is shown only once. Copy it now and share it securely.</small></div>}
          </article>
          <article className="panel">
            <div className="panel-title"><div><p className="eyebrow">Organisation members</p><h2>Users and roles</h2></div></div>
            {members.length===0?<p className="empty">No organisation members.</p>:members.map(member=><div className="resource" key={member.id}>
              <div><strong>{member.display_name||member.email}</strong><small>{member.email} · {member.role}</small></div>
              <div className="resource-actions">
                <select aria-label={`Role for ${member.email}`} value={memberRoleSelections[member.id]??member.role} disabled={member.id===authUser.id} onChange={event=>setMemberRoleSelections(current=>({...current,[member.id]:event.target.value}))}>{memberRoles.map(role=><option key={role} value={role}>{role}</option>)}</select>
                <button disabled={member.id===authUser.id||memberRoleSelections[member.id]===member.role} onClick={()=>updateMemberRole(member)}>Save role</button>
              </div>
            </div>)}
            <small>At least one owner must remain. You cannot change your own role.</small>
          </article>
        </section>}
        <section className="panel findings" id="findings">
          <div className="panel-title"><div><p className="eyebrow">Security posture</p><h2>Findings</h2></div></div>
          {activeAnsibleAdapters.length>0&&<label>Ansible adapter<select value={selectedAnsibleAdapter} onChange={event=>setSelectedAnsibleAdapter(event.target.value)}>{activeAnsibleAdapters.map(adapter=><option key={adapter.id} value={adapter.id}>{adapter.name}</option>)}</select></label>}
          {findings.length===0?<p className="empty">No active findings.</p>:findings.map(finding=><div className="finding" key={finding.id}><span className={`severity ${finding.severity}`}>{finding.severity}</span><div><strong>{finding.title}</strong><small>{finding.status} · {finding.category || 'security'} · {finding.evidence?.observed ?? 'evidence available'}</small></div>{finding.status==='active'&&<button onClick={()=>acknowledgeFinding(finding.id)}>Acknowledge</button>}{canCreateRemediation&&['active','acknowledged','in_progress'].includes(finding.status)&&finding.evidence?.setting==='PasswordAuthentication'&&finding.evidence?.expected==='no'&&<><button onClick={()=>remediate(finding.id)}>Create native plan</button>{activeAnsibleAdapters.length>0&&<button onClick={()=>remediate(finding.id,selectedAnsibleAdapter)}>Create Ansible plan</button>}</>}</div>)}
        </section>
        <section className="panel findings">
          <div className="panel-title"><div><p className="eyebrow">Discovery queue</p><h2>Jobs</h2></div></div>
          {jobs.length===0?<p className="empty">No discovery jobs.</p>:jobs.map(job=><div className="resource" key={job.id}><div><strong>{job.discovery_method.toUpperCase()} discovery · {job.status}</strong><small>{job.id}{job.resource_id?` · resource ${job.resource_id}`:''}{job.error_summary?` · ${job.error_summary}`:''}</small></div></div>)}
        </section>
        <section className="grid">
          <article className="panel">
            <div className="panel-title"><div><p className="eyebrow">Assessment</p><h2>Policies</h2></div></div>
            {policies.length===0?<p className="empty">No policies configured.</p>:policies.map(policy=><div className="resource" key={policy.id}><div><strong>{policy.name}</strong><small>{policy.severity} · {policy.category} · {policy.status}</small></div></div>)}
          </article>
          <article className="panel">
            <div className="panel-title"><div><p className="eyebrow">Expected state</p><h2>Baselines</h2></div></div>
            <form onSubmit={createBaseline}>
              <label>Name<input value={baselineName} onChange={event=>setBaselineName(event.target.value)} placeholder="Linux secure SSH" required /></label>
              <label>Description<input value={baselineDescription} onChange={event=>setBaselineDescription(event.target.value)} placeholder="Required server configuration" /></label>
              <label>Environment scope<select value={baselineEnvironment} onChange={event=>setBaselineEnvironment(event.target.value)}><option value="">All environments</option>{environments.map(environment=><option key={environment.id} value={environment.id}>{environment.name}</option>)}</select></label>
              <label>Expected settings (JSON)<textarea value={baselineState} onChange={event=>setBaselineState(event.target.value)} rows={5} required /></label>
              <button className="primary" type="submit">Create baseline</button>
            </form>
            {baselines.length===0?<p className="empty">No baselines configured.</p>:baselines.map(baseline=><div className="resource" key={baseline.id}><div><strong>{baseline.name}</strong><small>{baseline.status} · {baseline.environment_id?environments.find(environment=>environment.id===baseline.environment_id)?.name ?? 'scoped environment':'all environments'} · {Object.entries(baseline.state || {}).map(([key,value])=>`${key}=${value}`).join(', ')}</small></div></div>)}
          </article>
        </section>
        <section className="panel audit-panel" id="audit">
          <div className="panel-title"><div><p className="eyebrow">Operational history</p><h2>Audit events</h2><small>Recent activity for this organisation, including discovery, findings and remediation decisions.</small></div></div>
          <div className="audit-filters">
            <label htmlFor="audit-search">Search events<input id="audit-search" value={auditSearch} onChange={event=>setAuditSearch(event.target.value)} placeholder="Actor, action, target, or metadata" /></label>
            <small>Showing {visibleAuditEvents.length} of {auditEvents.length} recent events</small>
          </div>
          {visibleAuditEvents.length===0?<p className="empty">{auditEvents.length===0?'No audit events have been recorded yet.':'No events match this search.'}</p>:<div className="audit-events">
            {visibleAuditEvents.map(event=><article className="audit-event" key={event.id}>
              <div className="audit-event-heading"><strong>{event.action}</strong><time dateTime={event.created_at}>{new Date(event.created_at).toLocaleString()}</time></div>
              <small>{event.actor || 'System'} · {event.target_type}{event.target_id?` · ${event.target_id}`:''}</small>
              {event.correlation_id&&<small>Request {event.correlation_id}</small>}
              {event.metadata!==null&&event.metadata!==undefined&&<details><summary>Event details</summary><pre>{formatObservation(event.metadata)}</pre></details>}
            </article>)}
          </div>}
        </section>
      </main>
    </div>
  )
}

export default App
