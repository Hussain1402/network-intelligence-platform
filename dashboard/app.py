"""Local review console for the Network Intelligence Platform."""
from pathlib import Path
from datetime import datetime
import json
import os
import subprocess
import sys
import tempfile

import pandas as pd
import plotly.express as px
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / 'output'
SEC = ROOT / 'devsecops' / 'reports'
OUT.mkdir(exist_ok=True)
st.set_page_config(page_title='Network Intelligence | Operations', page_icon='◈', layout='wide')
st.markdown('''<style>
.block-container {max-width: 1500px; padding-top: 2rem; padding-bottom: 2rem;}
[data-testid="stSidebar"] {border-right: 1px solid #273448;}
[data-testid="stMetric"] {background:#142133; border:1px solid #2b3c50; border-radius:10px; padding:16px;}
[data-testid="stMetricLabel"] {color:#b8c8dc;}
h1,h2,h3 {letter-spacing:-.035em;}
.kicker {color:#69d4c9; font-size:.76rem; font-weight:700; letter-spacing:.17em; text-transform:uppercase; margin-bottom:.5rem;}
.hero {background:linear-gradient(110deg,#162a40,#142133);border:1px solid #30445c; border-radius:12px;padding:23px 25px;margin-bottom:20px;}
.hero h2 {margin:0;color:#f2f7ff;font-size:1.65rem;}
.hero p {color:#bccbdd;margin:8px 0 0;}
</style>''', unsafe_allow_html=True)

DEMOS = {
    'C · Order processing': ('order_processing_demo','order_app'),
    'C++ · Inventory management': ('inventory_management_demo','inventory_app'),
    'Original FunctionLog demo': ('functionlog_c_demo','function_execution'),
}
METRICS = {'latency_ms':'Latency (ms)', 'packet_loss_percent':'Packet loss (%)',
           'throughput_mbps':'Throughput (Mbps)', 'error_rate_percent':'Error rate (%)',
           'memory_usage_percent':'Memory utilization (%)', 'memory_used_mb':'Memory used (MB)'}


def load(path):
    try:
        data = json.loads(path.read_text(encoding='utf-8-sig'))
        if not isinstance(data, dict):
            raise ValueError('Expected a JSON object')
        return data
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        st.warning(f'Cannot read {path.name}: {exc}')
        return {}


def timestamp(path):
    if path.is_file():
        return datetime.fromtimestamp(path.stat().st_mtime).strftime('%d %b %Y, %H:%M:%S')
    return 'Not generated'


def pretty(v):
    return str(v).replace('_', ' ').capitalize()


def header(label, title, subtitle):
    st.markdown(f'<div class="kicker">{label}</div>', unsafe_allow_html=True)
    st.title(title)
    st.caption(subtitle)


def stats(items):
    for col, (label, value) in zip(st.columns(len(items)), items):
        col.metric(label, '—' if value is None else value)


def table(rows, columns=None):
    if not rows:
        st.caption('No records available.')
        return
    frame = pd.DataFrame(rows)
    if columns:
        frame = frame[[c for c in columns if c in frame.columns]]
    # Convert nested values to readable text rather than mixed Arrow types.
    for name in frame.columns:
        if frame[name].map(lambda v: isinstance(v, (dict, list))).any():
            frame[name] = frame[name].map(lambda v: json.dumps(v, ensure_ascii=False) if isinstance(v,(dict,list)) else str(v))
    st.dataframe(frame, hide_index=True, use_container_width=True)


def chart(fig):
    fig.update_layout(template='plotly_dark', paper_bgcolor='#142133', plot_bgcolor='#142133',
                      margin=dict(l=24,r=24,t=28,b=24), height=340, font=dict(color='#e2eaf6'))
    st.plotly_chart(fig, use_container_width=True)


def executable(name):
    return ROOT / 'build' / (name + ('.exe' if os.name == 'nt' else ''))


def run_commands(key, commands):
    """Run only fixed, locally defined command lists; never use a shell."""
    env = os.environ.copy()
    env['PATH'] = str(Path(sys.executable).parent) + os.pathsep + env.get('PATH','')
    if os.name == 'nt':
        toolchain = Path('C:/msys64/ucrt64/bin')
        if toolchain.is_dir():
            env['PATH'] = str(toolchain) + os.pathsep + env['PATH']
    logs = []
    ok = True
    with st.spinner('Running the existing project pipeline…'):
        for cmd in commands:
            logs.append('$ ' + subprocess.list2cmdline([str(x) for x in cmd]))
            try:
                proc = subprocess.run([str(x) for x in cmd], cwd=ROOT, env=env,
                                      shell=False, capture_output=True, text=True,
                                      encoding='utf-8', errors='replace', timeout=900)
                logs.extend([proc.stdout, proc.stderr, f'Exit code: {proc.returncode}'])
                if proc.returncode != 0:
                    ok = False
                    break
            except (OSError, subprocess.TimeoutExpired) as exc:
                logs.append(str(exc))
                ok = False
                break
    st.session_state['run_'+key] = {'ok':ok,'log':'\n'.join(logs),'at':datetime.now().strftime('%H:%M:%S')}
    return ok


def run_status(key):
    result = st.session_state.get('run_'+key)
    if result:
        if result['ok']:
            st.success('Last command sequence completed successfully at '+result['at']+'.')
        else:
            st.warning('Last run returned an error or policy block. Reports below are saved on disk and may be stale or incomplete; inspect the log.')
        with st.expander('Execution log', expanded=not result['ok']):
            st.code(result['log'][-40000:], language='text')


def build_commands(target):
    # Configure only when necessary; preserve the user's existing CMake generator.
    if executable(target).exists():
        return []
    return [['cmake','-S','.','-B','build'], ['cmake','--build','build','--target',target]]


def investigation(report):
    if not report:
        st.info('No investigation report has been generated yet.')
        return
    st.caption('Deterministic Mock AI · evidence-based investigation, not a confirmed diagnosis.')
    st.subheader('Observed evidence')
    for item in report.get('observed_evidence', []):
        st.write('• '+str(item))
    st.subheader('Root-cause hypotheses')
    for item in report.get('root_cause_hypotheses', []):
        with st.container(border=True):
            st.markdown('**'+str(item.get('hypothesis','Hypothesis'))+'**')
            st.caption(f"Confidence: {item.get('confidence','Not specified')}  |  Status: {item.get('status','Not specified')}")
            if item.get('reasoning'):
                st.write(item['reasoning'])
            for e in item.get('supporting_evidence', []):
                st.write('• '+str(e))
    st.subheader('Recommended diagnostic checks')
    table(report.get('recommended_diagnostic_checks', []), ['priority','check','purpose'])
    with st.expander('Limitations and complete report'):
        for item in report.get('limitations', []):
            st.write(item)
        st.json(report, expanded=False)


def ps1():
    header('01 / APPLICATION INTELLIGENCE','Function execution analysis','Reusable C library · C and C++ application integration')
    choice = st.selectbox('Application', list(DEMOS))
    target, stem = DEMOS[choice]
    evidence_path = OUT / f'{stem}_evidence.json'
    ai_path = OUT / f'{stem}_ai_report.json'
    if st.button('Run application & investigate', type='primary'):
        commands = build_commands(target) + [[executable(target)], [sys.executable, ROOT/'python/functionlog_mock_ai.py', evidence_path, ai_path]]
        run_commands('ps1_'+stem, commands)
    run_status('ps1_'+stem)
    d = load(evidence_path)
    st.caption(f'Saved evidence: {evidence_path.name} · {timestamp(evidence_path)}')
    if not d:
        st.info('Run the selected application to generate evidence.')
        return
    s = d.get('summary', {})
    rate = s.get('failure_rate_percent')
    stats([('Executions',s.get('total_executions')),('Successful',s.get('successful_executions')),('Failed',s.get('failed_executions')),('Failure rate',f'{rate:.2f}%' if isinstance(rate,(int,float)) else None)])
    tabs = st.tabs(['Execution overview','Failure trace','Mock AI investigation','Raw evidence'])
    records = d.get('execution_records', [])
    with tabs[0]:
        if records:
            df = pd.DataFrame(records)
            if {'function_name','execution_time_ms','status','id'}.issubset(df.columns):
                df['Execution'] = df['id'].astype(str)+' · '+df['function_name']
                chart(px.bar(df,x='Execution',y='execution_time_ms',color='status',color_discrete_map={'SUCCESS':'#45c5a4','FAILED':'#ff757d','IN_PROGRESS':'#e6b85c'},labels={'execution_time_ms':'Duration (ms)','status':'Status'}))
        st.subheader('Execution records')
        table(records,['id','parent_id','function_name','caller_name','status','execution_time_ms','error_code','error_message'])
        with st.expander('Per-function statistics'):
            table(d.get('function_statistics',[]))
    with tabs[1]:
        failed = [r for r in records if r.get('status') == 'FAILED']
        by_id = {r.get('id'):r for r in records}
        if not failed:
            st.success('No failed functions in this evidence.')
        for r in failed:
            child_failed = any(x.get('parent_id') == r.get('id') for x in failed)
            parent = by_id.get(r.get('parent_id'),{})
            with st.container(border=True):
                st.markdown(f"**{r.get('function_name')} · execution {r.get('id')}**")
                st.caption('Possible propagated failure' if child_failed else 'Originating observed failure candidate')
                st.write(f"Error {r.get('error_code')}: {r.get('error_message')}")
                st.write('Parent: '+str(parent.get('function_name','Application entry point')))
    with tabs[2]:
        st.caption(f'Investigation report: {timestamp(ai_path)}')
        investigation(load(ai_path))
    with tabs[3]:
        st.json(d, expanded=False)
        st.download_button('Download execution JSON', evidence_path.read_bytes(), evidence_path.name, 'application/json')


def ps2():
    header('02 / NETWORK INTELLIGENCE','Network performance analytics','Analyze recorded metrics, detect anomalies and identify recovery trends.')
    options = ['data/network_metrics.csv']
    if (ROOT/'data/new_network_metrics.csv').is_file():
        options.insert(0,'data/new_network_metrics.csv')
    choice = st.selectbox('Dataset',options+['Upload CSV'])
    upload = st.file_uploader('Upload network metrics CSV', type=['csv']) if choice=='Upload CSV' else None
    st.caption('CSV schema: timestamp, latency_ms, packet_loss_percent, throughput_mbps, error_rate_percent, memory_used_mb, memory_usage_percent')
    if st.button('Analyze network dataset', type='primary', disabled=choice=='Upload CSV' and upload is None):
        try:
            with tempfile.TemporaryDirectory(prefix='nip-data-') as tmp:
                path = ROOT/choice
                if upload is not None:
                    path = Path(tmp)/'network_metrics.csv'
                    raw = upload.getvalue()
                    if len(raw)>10*1024*1024:
                        raise ValueError('CSV exceeds the 10 MB local demo limit.')
                    path.write_text(raw.decode('utf-8-sig'),encoding='utf-8',newline='\n')
                if not path.is_file():
                    raise ValueError('Dataset not found.')
                commands = build_commands('network_pipeline_demo') + [
                    [executable('network_pipeline_demo'),path,OUT],
                    [sys.executable,ROOT/'python/network_evidence.py',OUT/'network_anomaly_report.json',OUT/'network_analytics_report.json',OUT/'network_trend_report.json',OUT/'ps2_investigation_evidence.json'],
                    [sys.executable,ROOT/'python/network_mock_ai.py',OUT/'ps2_investigation_evidence.json',OUT/'ps2_ai_investigation_report.json']]
                if run_commands('ps2',commands):
                    st.session_state['ps2_dataset'] = upload.name if upload is not None else choice
        except (OSError, ValueError) as exc:
            st.error(str(exc))
    run_status('ps2')
    p=OUT/'network_anomaly_report.json'
    d=load(p)
    st.caption('Saved analysis · '+timestamp(p)+' · Last successful dashboard dataset: '+st.session_state.get('ps2_dataset','not recorded in this session'))
    if not d:
        st.info('Analyze a dataset to generate reports.')
        return
    s=d.get('summary',{}); total=s.get('total_measurements'); anomalies=s.get('anomaly_count')
    rate=f'{100*anomalies/total:.2f}%' if isinstance(total,(int,float)) and total>0 and isinstance(anomalies,(int,float)) else None
    stats([('Measurements',total),('Normal',s.get('normal_count')),('Anomalous',anomalies),('Anomaly rate',rate)])
    t1,t2,t3,t4=st.tabs(['Network trends','Anomaly evidence','Mock AI investigation','Reports'])
    rows=d.get('measurements',[])
    with t1:
        if rows:
            df=pd.DataFrame(rows)
            available=[m for m in METRICS if m in df.columns]
            if available and 'timestamp' in df.columns:
                metric=st.selectbox('Metric',available,format_func=lambda x:METRICS[x])
                fig=px.line(df,x='timestamp',y=metric,markers=True,labels={metric:METRICS[metric],'timestamp':'Measurement time'})
                fig.update_traces(line_color='#65b9ff',marker=dict(size=5))
                if 'is_anomaly' in df:
                    flagged=df[df['is_anomaly']==True]
                    fig.add_scatter(x=flagged['timestamp'],y=flagged[metric],mode='markers',name='Flagged measurement',marker=dict(size=10,color='#ff757d'))
                chart(fig)
        st.subheader('Detected trends and recovery')
        table(load(OUT/'network_trend_report.json').get('trends',[]),['metric','detected','recovered','start_timestamp','end_timestamp','recovery_timestamp','deviation_percent'])
        st.subheader('Aggregate statistics')
        statistics=load(OUT/'network_analytics_report.json').get('statistics',{})
        table([{'metric':METRICS.get(k,k),**v} for k,v in statistics.items() if isinstance(v,dict)])
    with t2:
        table([r for r in rows if r.get('is_anomaly')],['timestamp',*METRICS,'reasons'])
        with st.expander('Thresholds'): st.json(d.get('thresholds',{}))
    with t3:
        investigation(load(OUT/'ps2_ai_investigation_report.json'))
    with t4:
        for name in ['network_anomaly_report.json','network_analytics_report.json','network_trend_report.json','ps2_investigation_evidence.json','ps2_ai_investigation_report.json']:
            file=OUT/name
            if file.is_file():
                st.download_button(name,file.read_bytes(),name,'application/json',key='ps2_download_'+name)


def ps3():
    header('03 / SECURITY INTELLIGENCE','DevSecOps operations','Rule-based source assessment · policy enforcement · controlled remediation verification')
    a,b=st.columns(2)
    target=a.selectbox('Scan fixture',['vulnerable_app','clean_app'],format_func=lambda x:pretty(x))
    profile=b.selectbox('Security policy',['report_only','balanced','strict'],format_func=pretty)
    st.caption('Report-only is for demonstration; balanced and strict may block findings. Remediation never targets arbitrary paths from this dashboard.')
    if st.session_state.pop('approval_reset_pending',False):
        st.session_state['approval']=False
    approval=st.checkbox('I approve verification of proposed changes in a temporary working copy.',key='approval')
    left,right=st.columns(2)
    scan=left.button('Run assessment & preview',type='primary')
    remediate=right.button('Run approved verification',disabled=not approval)
    if scan or remediate:
        cmd=[sys.executable,ROOT/'devsecops/agent/orchestrator.py','--project-root',ROOT,'--profile',profile,'--scan-target',ROOT/'devsecops/fixtures'/target]
        if remediate:
            cmd.append('--approve-remediation')
        run_commands('ps3',[cmd])
        st.session_state['approval_reset_pending']=True
        st.rerun()
    # Each approved verification requires a fresh acknowledgement.
    run_status('ps3')
    p=SEC/'pipeline_report.json'; d=load(p); scan_report=load(SEC/'security_scan_report.json')
    st.caption(f'Saved pipeline report · {timestamp(p)}')
    if not d and not scan_report:
        st.info('Run an assessment to generate security reports.')
        return
    sec=d.get('security',{}); ss=scan_report.get('summary',{}); policy=d.get('policy',{})
    rem=d.get('remediation',{}); ver=rem.get('verification',{}) or {}; post=ver.get('post_remediation_scan') or {}
    stats([('Initial findings',sec.get('total_findings',ss.get('total_findings'))),('High severity',sec.get('severity_counts',ss.get('severity_counts',{})).get('high')),('Post-remediation findings',post.get('total_findings')),('Pipeline status',pretty(d['overall_status']) if 'overall_status' in d else None)])
    st.caption('Saved scan target: '+str(scan_report.get('scan_root','Not specified'))+' · Policy: '+str(d.get('security_policy',{}).get('mode','Not specified')))
    t1,t2,t3,t4=st.tabs(['Security findings','Remediation & verification','Pipeline execution','Investigation & policy'])
    with t1:
        counts=ss.get('severity_counts',sec.get('severity_counts',{}))
        if counts:
            df=pd.DataFrame({'Severity':list(counts),'Findings':list(counts.values())})
            chart(px.bar(df,x='Severity',y='Findings',color='Severity',color_discrete_map={'critical':'#f04b71','high':'#ff757d','medium':'#e6b85c','low':'#65b9ff'}))
        table(scan_report.get('findings',[]),['rule_id','severity','file','line','message','description','recommendation'])
        if ss.get('total_findings')==0:
            st.info('No findings detected by the configured scanner. This is not a complete security audit.')
        with st.expander('Raw scan report'): st.json(scan_report,expanded=False)
    with t2:
        plan=load(SEC/'remediation_plan.json')
        stats([('Proposals',rem.get('proposals_generated',plan.get('proposals_generated'))),('Patch previews',rem.get('patches_generated',plan.get('patches_generated'))),('Resolved findings',ver.get('summary',{}).get('resolved_findings'))])
        if ver:
            st.write('Verification status: **'+pretty(ver.get('status','unknown'))+'**')
            if ver.get('original_source_unchanged') is True:
                st.success('Verification report records that the original scan-target source remained unchanged.')
            elif ver.get('original_source_unchanged') is False:
                st.error('Original scan-target changes detected by the pipeline.')
            if post:
                st.write(f"Post-remediation scan: **{post.get('total_findings','—')} findings** detected by the configured scanner.")
            table(ver.get('original_finding_verification',[]),['rule_id','file','original_count','remaining_count','resolved_count','status'])
        else:
            st.info('No remediation verification recorded yet.')
        with st.expander('Proposed fixes'):
            table(plan.get('proposals',[]))
        patch=SEC/'remediation_preview.patch'
        if patch.is_file():
            with st.expander('Patch preview'):
                st.code(patch.read_text(encoding='utf-8',errors='replace')[:60000],language='diff')
    with t3:
        summary=d.get('summary',{})
        stats([('Steps',summary.get('total_steps')),('Passed',summary.get('passed')),('Failed',summary.get('failed')),('Skipped',summary.get('skipped'))])
        table(d.get('steps',[]),['name','status','return_code','duration_seconds'])
        with st.expander('Complete pipeline report'): st.json(d,expanded=False)
    with t4:
        st.subheader('Policy decision')
        st.write('Decision: **'+pretty(policy.get('decision','unknown'))+'**')
        table(load(SEC/'security_policy_report.json').get('decisions',[]))
        st.subheader('Security investigation')
        table(load(SEC/'security_investigation_report.json').get('investigations',[]))
        st.caption('Security investigations and remediation suggestions are rule-based and require review.')


def overview():
    header('PLATFORM / OVERVIEW','Operations console','One workspace for application execution, network performance and software security.')
    st.markdown('<div class="hero"><h2>Observe. Investigate. Verify.</h2><p>Explore real execution evidence and run the existing C/C++ and Python modules from a single local interface.</p></div>',unsafe_allow_html=True)
    apps=[load(OUT/'order_app_evidence.json'),load(OUT/'inventory_app_evidence.json')]
    available=[a for a in apps if a.get('summary')]
    total=sum(a['summary'].get('total_executions',0) for a in available) if available else None
    net=load(OUT/'network_anomaly_report.json').get('summary',{})
    pipe=load(SEC/'pipeline_report.json')
    findings=pipe.get('security',{}).get('total_findings')
    post=(pipe.get('remediation',{}).get('verification',{}).get('post_remediation_scan') or {}).get('total_findings')
    stats([('Independent app executions',total),('Network anomalies',net.get('anomaly_count')),('Initial security findings',findings),('Post-remediation findings',post)])
    st.caption('Metrics reflect saved local reports, not live production telemetry. Missing reports are shown as —.')
    st.subheader('Module workspace')
    for col,(num,title,desc,page) in zip(st.columns(3),[
        ('PS1','FunctionLog','Execution timing, nested calls and failure analysis.','PS1 · Function logs'),
        ('PS2','Network analytics','Metric trends, anomaly evidence and recovery analysis.','PS2 · Network analytics'),
        ('PS3','DevSecOps','Security assessment, policy and verified remediation.','PS3 · DevSecOps')]):
        with col:
            with st.container(border=True):
                st.caption(num); st.subheader(title); st.write(desc)
                st.button('Open module',key='go_'+num,on_click=lambda p=page:st.session_state.update({'nav':p}))
    left,right=st.columns(2)
    with left:
        st.subheader('Network latency')
        rows=load(OUT/'network_anomaly_report.json').get('measurements',[])
        if rows and 'latency_ms' in rows[0]:
            df=pd.DataFrame(rows)
            chart(px.line(df,x='timestamp',y='latency_ms',markers=True,labels={'latency_ms':'Latency (ms)','timestamp':'Measurement time'},color_discrete_sequence=['#65b9ff']))
        else: st.info('Run PS2 to generate network evidence.')
    with right:
        st.subheader('Independent application results')
        rows=[]
        for label,app in zip(['Order processing (C)','Inventory management (C++)'],apps):
            if app.get('summary'):
                s=app['summary']
                rows.extend([{'Application':label,'Status':'Successful','Executions':s.get('successful_executions',0)},{'Application':label,'Status':'Failed','Executions':s.get('failed_executions',0)}])
        if rows: chart(px.bar(pd.DataFrame(rows),x='Application',y='Executions',color='Status',color_discrete_map={'Successful':'#45c5a4','Failed':'#ff757d'}))
        else: st.info('Run PS1 to generate independent application evidence.')
    st.subheader('Evidence inventory')
    table([{'Module':module,'Report':p.name,'Last modified':timestamp(p)} for module,p in [('PS1',OUT/'order_app_evidence.json'),('PS1',OUT/'inventory_app_evidence.json'),('PS2',OUT/'network_anomaly_report.json'),('PS3',SEC/'pipeline_report.json')]])


def reports():
    header('PLATFORM / EVIDENCE','Reports library','Inspect and download the generated local CSV, JSON and patch artifacts.')
    files=sorted([p for folder in (OUT,SEC) if folder.is_dir() for p in folder.iterdir() if p.is_file() and p.suffix.lower() in ('.json','.csv','.patch')], key=lambda p:str(p.relative_to(ROOT)))
    if not files:
        st.info('No generated reports found.')
        return
    p=st.selectbox('Report',files,format_func=lambda p:str(p.relative_to(ROOT)))
    st.caption(timestamp(p))
    st.download_button('Download report',p.read_bytes(),p.name)
    if p.suffix=='.json': st.json(load(p),expanded=False)
    elif p.suffix=='.csv':
        try: st.dataframe(pd.read_csv(p),hide_index=True,use_container_width=True)
        except Exception as exc: st.warning(str(exc))
    else: st.code(p.read_text(encoding='utf-8',errors='replace')[:60000],language='diff')


with st.sidebar:
    st.markdown('### ◈ NETWORK INTELLIGENCE')
    st.caption('LOCAL OPERATIONS CONSOLE')
    nav=st.radio('Workspace',['Overview','PS1 · Function logs','PS2 · Network analytics','PS3 · DevSecOps','Reports'],key='nav',label_visibility='collapsed')
    st.divider()
    st.caption('C / C++ / Python  ·  Local demo')
    st.caption('Evidence is generated by the existing project. No live network or production connection.')
    st.markdown('[Source repository](https://github.com/Hussain1402/network-intelligence-platform)')
    if st.button('Refresh saved reports'):
        st.rerun()
{'Overview':overview,'PS1 · Function logs':ps1,'PS2 · Network analytics':ps2,'PS3 · DevSecOps':ps3,'Reports':reports}[nav]()
