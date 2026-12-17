"""Run: streamlit run phase6_dashboard.py --server.headless true"""
from pathlib import Path
from collections import Counter
import pandas as pd
import streamlit as st
from phase6_reporting import load_portfolio, frame_rows, summarise, as_csv, portfolio_pdf, vendor_pdf

st.set_page_config(page_title='Synthetic Banking TPRM | Portfolio',page_icon='🛡️',layout='wide')
st.markdown('''<style>
.block-container{padding-top:1.4rem;max-width:1500px}
h1,h2,h3 {color:#16324F}
[data-testid="stMetric"]{background:#ECF3F7;border:1px solid #D5E4ED;border-radius:12px;padding:12px}
</style>''',unsafe_allow_html=True)
# Fail closed by default. Deploy OIDC identity verification using native Streamlit auth.
# The explicit demo bypass is ONLY for local synthetic-data demonstrations.
import os

if os.environ.get('TPRM_DEMO_MODE') != '1':
    allowed = {x.strip().casefold() for x in os.environ.get('TPRM_AUTHORISED_USERS','').split(',') if x.strip()}
    try:
        authenticated = bool(st.user.is_logged_in)
        email = str(getattr(st.user,'email','')).casefold()
    except Exception:
        authenticated = False
        email = ''
    if not authenticated:
        st.error('Access denied. Authentication through the approved identity provider is required.')
        try:
            if st.button('Sign in',type='primary'):
                st.login()
        except Exception:
            st.info('OIDC is not configured. The service remains unavailable.')
        st.stop()
    if not allowed or email not in allowed:
        st.error('Access denied. The authenticated user is not authorised to view this portfolio.')
        st.stop()
    st.sidebar.caption('Signed in as '+email)
    if st.sidebar.button('Sign out'):
        st.logout()
else:
    st.error('LOCAL SYNTHETIC DEMO MODE: authentication bypass is enabled. Never expose this configuration to a network.')
ROOT=Path(os.environ.get('TPRM_DATA_ROOT',str(Path(__file__).resolve().parent))).resolve()
if os.environ.get('TPRM_DEMO_MODE') != '1':
    from security import verify_release_snapshot
    try:
        key=os.environ.get('TPRM_RELEASE_SIGNING_KEY','').encode()
        # Demand a signed, untampered batch snapshot before rendering any reports.
        verify_release_snapshot(ROOT,key)
    except (ValueError,KeyError,OSError) as exc:
        st.error('Release integrity verification failed. Refusing to display assessment data.')
        st.stop()

@st.cache_resource(show_spinner='Validating TPRM evidence and scorecards...')
def get_data(folder:str):
    return load_portfolio(Path(folder))

try:p=get_data(str(ROOT))
except (ValueError,FileNotFoundError,KeyError) as exc:
    st.error(f'Unable to load portfolio: {exc}');st.stop()

st.title('Banking TPRM | Vendor cyber-posture assessor')
st.caption('60 fictional service contracts | DORA, EBA, PRA, FCA and US guidance review candidates | Phases 1-5 integrated')
st.warning('SYNTHETIC DEMONSTRATION. Regulatory citations are unverified candidates, not confirmed breaches. CAPs and letters are unsigned drafts. Read-only dashboard.',icon='⚠️')

rows=frame_rows(p)
all_categories=sorted({r['service_category'] for r in rows})
all_bands=['Critical','High','Moderate','Low']
with st.sidebar:
    st.header('Portfolio filters')
    categories=st.multiselect('Business service category',all_categories,default=all_categories)
    bands=st.multiselect('Residual risk classification',all_bands,default=all_bands)
    min_score=st.slider('Minimum residual risk /100',0.0,100.0,0.0,1.0)
    text=st.text_input('Vendor ID or name contains','',placeholder='e.g. VND-001')
    st.divider()
    st.info('Filter controls affect dashboard metrics and filtered exports. Evidence and regulatory findings remain draft review records.')

filtered=[r for r in rows if r['service_category'] in categories and r['risk_band'] in bands and
          r['residual_risk']>=min_score and text.casefold() in (r['vendor_id']+' '+r['vendor_name']).casefold()]
ids={r['vendor_id'] for r in filtered}
summary=summarise(p,ids)
tab1,tab2,tab3,tab4,tab5=st.tabs(['Portfolio overview','Vendor details','Concentration','Regulatory review','Remediation & exports'])
with tab1:
    c1,c2,c3,c4,c5=st.columns(5)
    for metric in [(c1,'Contracts in view',summary['vendors']),
                   (c2,'Avg inherent risk',f"{summary['average_inherent']:.2f}"),
                   (c3,'Avg residual risk',f"{summary['average_residual']:.2f}"),
                   (c4,'CAP action proposals',summary['CAP_actions']),
                   (c5,'Candidate regulatory links',summary['candidate_regulatory_links'])]:
        metric[0].metric(metric[1],metric[2])
    left,right=st.columns([1,2])
    with left:
        st.subheader('Risk classification')
        values=pd.DataFrame({'Band':all_bands,'Vendors':[summary['bands'].get(b,0) for b in all_bands]}).set_index('Band')
        st.bar_chart(values)
        st.caption(f"{summary['contradictions']} cross-document discrepancies; 0 confirmed breaches.")
    with right:
        st.subheader('Vendor risk register')
        df=pd.DataFrame(filtered).sort_values(['residual_risk','vendor_id'],ascending=[False,True]) if filtered else pd.DataFrame(columns=list(rows[0]))
        st.dataframe(df,width='stretch',hide_index=True,height=365)
    st.download_button('Download filtered vendor register (CSV)',as_csv(filtered),'filtered_vendors.csv','text/csv')

with tab2:
    if not filtered:
        st.info('No vendors match the current filters. Adjust the sidebar filters.')
    else:
        labels={f"{r['vendor_id']} | {r['vendor_name']}":r['vendor_id'] for r in filtered}
        chosen=st.selectbox('Choose vendor',list(labels))
        vid=labels[chosen]
        card=next(c for c in p.scorecards if c['vendor_id']==vid)
        cap=p.caps[vid]
        st.subheader(f"{card['vendor_name']} | {card['contract_id']}")
        vc1,vc2,vc3,vc4=st.columns(4)
        vc1.metric('Inherent',f"{card['inherent_risk']:.2f}/100")
        vc2.metric('Residual',f"{card['residual_risk']:.2f}/100")
        vc3.metric('Concentration proxy',f"{card['concentration_exposure']:.2f}/100")
        vc4.metric('Draft actions',len(cap['actions']))
        detail1,detail2=st.columns(2)
        with detail1:
            st.markdown('**Inherent dimensions**')
            st.dataframe(pd.DataFrame([{'Dimension':k,'Score':v} for k,v in card['dimensions'].items()]),hide_index=True,width='stretch')
        with detail2:
            st.markdown('**Control subscores**')
            st.dataframe(pd.DataFrame([{'Control':k,'Score':v} for k,v in card['control_subscores'].items()]),hide_index=True,width='stretch')
        st.markdown('**Evidence-linked contractual findings**')
        finds=[f for f in p.findings if f['vendor_id']==vid]
        if not finds:st.info('No registered contractual deficiencies.')
        for f in finds:
            e=f['evidence']
            with st.expander(f"{f['issue_code']} | {e['section']}"):
                st.code(f"{e['document_path']}#{e['section']}",language='text')
                st.write(e['excerpt'])
                st.info('Assessment requires human verification of scope and contractual context.')
        conflicts=[x for x in p.contradictions if x['vendor_id']==vid]
        if conflicts:
            st.markdown('**Contradictory evidence**')
            for c in conflicts:
                st.warning(f"{c['attribute']}: {c['first_value']} vs {c['second_value']}")
                st.caption(f"{c['first_evidence']['document_path']}#{c['first_evidence']['section']} and {c['second_evidence']['document_path']}#{c['second_evidence']['section']}")
        st.download_button('Download vendor scorecard PDF',vendor_pdf(p,vid),f'{vid}_scorecard.pdf','application/pdf')

with tab3:
    st.subheader('Shared fourth-party and subcontractor dependency concentration')
    c=p.concentration
    st.metric('Dependency relationship HHI',f"{c['dependency_relationship_hhi']:.2f}")
    st.caption('Relative HHI across overlapping fictionally identified supplier links. Not a market concentration HHI and not a probability of disruption.')
    dep=[{'subcontractor_id':sid,**details} for sid,details in c['supplier_dependencies'].items()]
    st.dataframe(pd.DataFrame(dep).sort_values('contract_count',ascending=False),hide_index=True,width='stretch')
    st.download_button('Export shared dependency matrix',as_csv(dep),'subcontractor_dependency_matrix.csv','text/csv')
    st.markdown('**Filtered vendors with highest shared-dependency exposure**')
    st.dataframe(pd.DataFrame(sorted(filtered,key=lambda x:-x['concentration_exposure']))[['vendor_id','vendor_name','concentration_exposure','service_category']] if filtered else pd.DataFrame(),hide_index=True,width='stretch')

with tab4:
    st.subheader('Candidate mapping review, not a breach register')
    all_links=[m for m in p.mappings if m['vendor_id'] in ids]
    frameworks=sorted({m['framework_code'] for m in all_links})
    enabled=st.multiselect('Framework',frameworks,default=frameworks,key='framework_filter')
    selected=[m for m in all_links if m['framework_code'] in enabled]
    st.metric('Mapping relationships (not unique deficiencies)',len(selected))
    link_rows=[{'vendor_id':m['vendor_id'],'issue_code':m['issue_code'], 'framework':m['framework_code'],
                'candidate_provision':m['provision_locator'],'evidence':m['source_evidence']['path']+'#'+m['source_evidence']['section'],
                'scope':m['applicability_status'],'verified':m['regulation_text_verified'],'breach':m['confirmed_breach']} for m in selected]
    st.dataframe(pd.DataFrame(link_rows),width='stretch',hide_index=True,height=420)
    st.download_button('Export filtered regulatory links',as_csv(link_rows),'candidate_regulatory_links.csv','text/csv')
    st.caption('Article-level DORA references are candidate locators; EBA/PRA/FCA/US mappings use thematic sections. No automatic legal-text verification has been performed.')

with tab5:
    st.subheader('Corrective action plan register')
    actions=[a for a in p.actions if a['vendor_id'] in ids]
    priority_filter=st.multiselect('Action priority',['P1','P2','P3'],default=['P1','P2','P3'])
    actions=[a for a in actions if a['priority'] in priority_filter]
    ac1,ac2,ac3=st.columns(3)
    ac1.metric('Action proposals',len(actions));ac2.metric('Priority 1',sum(a['priority']=='P1' for a in actions));ac3.metric('Approved actions',0)
    st.dataframe(pd.DataFrame(actions),hide_index=True,width='stretch',height=390)
    with st.expander('Required approval and closure workflow'):
        st.markdown('1. TPRM analyst validates original evidence.\n2. Legal/Compliance confirms regulatory references and applicability.\n3. Business service owner agrees dates, acceptance and interim controls.\n4. Vendor confirms owner and target.\n5. Reviewer verifies closure evidence before reducing risk.')
        st.info('Workflow is informational only. This dashboard does not update approvals, dispatch letters, or accept risk.')
    st.download_button('Download displayed remediation tracker (CSV)',as_csv(actions),'filtered_CAP_actions.csv','text/csv')
    st.download_button('Download filtered executive PDF',portfolio_pdf(p,ids),'filtered_executive_report.pdf','application/pdf')
    st.download_button('Download complete executive PDF',portfolio_pdf(p),'executive_portfolio_report.pdf','application/pdf')

st.caption('Method: Pydantic-validated joins to prior phase outputs. Internal demonstration weights and target dates are not regulatory mandates.')
