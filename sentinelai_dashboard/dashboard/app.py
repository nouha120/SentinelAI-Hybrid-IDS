"""SentinelAI — offline network intrusion-detection dashboard."""
from __future__ import annotations
import io
from pathlib import Path
import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from sklearn.metrics import confusion_matrix, classification_report
from inference import SentinelEngine, InputValidationError, VALID_POLICIES
import io
st.set_page_config(page_title='SentinelAI | Security Operations', page_icon='🛡️', layout='wide', initial_sidebar_state='expanded')

st.markdown('''<style>
.stApp {background: #0b1020; color: #e4eaf7;}
[data-testid="stSidebar"] {background:#10182b; border-right: 1px solid #23304a;}
h1,h2,h3 {letter-spacing:-.03em;}
[data-testid="stMetric"] {background:linear-gradient(140deg,#151f34,#0e1729);border:1px solid #273854;padding:18px 20px;border-radius:14px;}
[data-testid="stMetricLabel"] {color:#99aec9;}
[data-testid="stMetricValue"] {color:#eaf4ff;}
.stButton > button[kind="primary"] {background:#2563eb;border:0;}
div[data-testid="stTabs"] button {font-weight:600;}
.sentinel-eyebrow {color:#55c7dc;font-size:.84rem;font-weight:700;letter-spacing:.12em;text-transform:uppercase;}
.sentinel-muted {color:#9cb1ce;font-size:.95rem;}
.sentinel-tag {display:inline-block;background:#153047;color:#8de4e5;border:1px solid #24566d;padding:.23rem .62rem;border-radius:24px;font-size:.78rem;font-weight:700;}
</style>''', unsafe_allow_html=True)

@st.cache_resource(show_spinner='Loading SentinelAI detection models…')
def load_engine(profile='78', external_dir=''):
    return SentinelEngine(profile=profile, external_dir=external_dir or None)

@st.cache_data(show_spinner=False)
def read_uploaded(contents: bytes, filename: str):
    if filename.lower().endswith(".parquet"):
        return pd.read_parquet(io.BytesIO(contents))

    return pd.read_csv(
        io.BytesIO(contents),
        low_memory=False,
        encoding="utf-8-sig"
    )
@st.cache_data(show_spinner=False)
def run_inference(contents: bytes, mode: str, include_anomalies: bool,profile: str, external_dir: str, filename: str):
    engine = load_engine(profile, external_dir)
    frame = engine.prepare_frame(read_uploaded(contents, filename))
    predictions = engine.predict(frame, mode, include_anomalies)
    return frame, predictions


def style_plot(fig, height=360):
    fig.update_layout(template='plotly_dark', paper_bgcolor='rgba(0,0,0,0)',plot_bgcolor='rgba(0,0,0,0)',
                      font=dict(color='#d8e5f7'), margin=dict(l=20,r=20,t=35,b=35),height=height,
                      xaxis=dict(showgrid=False),yaxis=dict(gridcolor='#263651'))
    return fig


def metric_pct(a,b):
    return f'{100*a/b:.2f}%' if b else '—'

st.sidebar.markdown('### 🛡️ SENTINELAI')
st.sidebar.caption('HYBRID INTRUSION DETECTION · OFFLINE')
st.sidebar.divider()
st.sidebar.markdown('**Detection configuration**')
profile_label = st.sidebar.selectbox('Model input format', ['CIC-IDS2017 — 78 features', 'External dataset — 77 features'])
profile = '77' if profile_label.startswith('External') else '78'
external_dir = ''
if profile == '77':
    external_dir = st.sidebar.text_input('77-feature model folder', help='Folder created by notebook 14, containing xgboost_77_features.json and xgboost_77_preprocessing.joblib')
    st.sidebar.caption('Separate XGBoost model. Protocol is ignored. Anomaly and hybrid modes are unavailable.')
policies = VALID_POLICIES if profile == '78' else ('XGBoost Only',)
mode = st.sidebar.selectbox('Detection mode', policies, index=0,
    help='XGBoost-only is the development-selected default. Hybrid modes are exploratory, not recommended for operational alerts.')
include_anomalies = st.sidebar.checkbox('Compute anomaly scores', value=profile == '78', disabled=profile == '77',
    help='Adds Isolation Forest scores for analysis, even if XGBoost-only is selected.')
if mode != 'XGBoost Only':
    st.sidebar.warning('Experimental hybrid mode. Validation results showed increased false alarms for full-class classification.')
st.sidebar.divider()
st.sidebar.markdown('**Input data**')
upload = st.sidebar.file_uploader('Upload network-flow CSV', type=['csv', 'parquet'], help=f'Requires the selected model’s {profile} numerical feature columns. Labels are optional.')
st.sidebar.caption('No network capture or PCAP parsing. Files are analyzed locally.')
st.sidebar.divider()
st.sidebar.markdown('<span class="sentinel-tag">● OFFLINE MODE</span>', unsafe_allow_html=True)
st.sidebar.caption('Research prototype · Validate independently before operational use.')

st.markdown('<div class="sentinel-eyebrow">Security analytics platform</div>', unsafe_allow_html=True)
st.title('Network Intrusion Detection')
st.markdown('<div class="sentinel-muted">Analyze network-flow records, identify known threats, and investigate unusual traffic using trained ML models.</div>', unsafe_allow_html=True)
st.write('')

if upload is None:
    a,b,c = st.columns(3)
    a.metric('Ready for analysis', '15 classes')
    b.metric('Required network features', profile)
    c.metric('Default detector', 'XGBoost')
    st.info(f'Upload a flow-feature CSV compatible with the selected {profile}-feature model. Raw PCAP is not supported.')
    with st.expander('What data format is supported?'):
        try:
            eng = load_engine(profile, external_dir)
            st.write('Feature headers must match these names (column order in the uploaded file may differ):')
            st.code(', '.join(eng.feature_cols), language='text')
            st.caption('An optional Label column enables classification metrics. Uploaded data are not used to retrain the models.')
        except Exception as e:
            st.error(f'Model bundle cannot load: {e}')
    st.stop()

try:
    data = upload.getvalue()
    with st.spinner('Running inference on uploaded network flows…'):
        raw, pred = run_inference(data, mode, include_anomalies, profile, external_dir, upload.name)
except (InputValidationError, ValueError) as e:
    st.error(f'Input validation failed: {e}')
    st.stop()
except Exception as e:
    st.error(f'Inference could not complete: {type(e).__name__}: {e}')
    st.stop()

n=len(pred)
known=int((pred.status=='KNOWN ATTACK').sum())
suspicious=int((pred.status=='SUSPICIOUS').sum())
benign=int((pred.status=='BENIGN').sum())
alerts=known+suspicious
st.caption(f'**Dataset:** {upload.name}  ·  {n:,} rows  ·  {mode}  ·  Results are model predictions, not confirmed security incidents')
cols = st.columns(4)
cols[0].metric('Network flows', f'{n:,}')
cols[1].metric('Known attack alerts', f'{known:,}', f'{100*known/n:.2f}% of traffic')
cols[2].metric('Suspicious flows', f'{suspicious:,}')
cols[3].metric('Predicted benign', f'{benign:,}')

tabs = st.tabs(['Overview', 'Traffic explorer', 'Anomaly analysis', 'Evaluation', 'Exports'])
with tabs[0]:
    left,right=st.columns([1,1])
    with left:
        counts=pred.status.value_counts().reindex(['BENIGN','KNOWN ATTACK','SUSPICIOUS'],fill_value=0).reset_index()
        counts.columns=['Status','Count']
        fig=px.pie(counts,names='Status',values='Count',hole=.65,color='Status',color_discrete_map={'BENIGN':'#36b39a','KNOWN ATTACK':'#fb7185','SUSPICIOUS':'#f8b454'},title='Traffic classification')
        fig.update_traces(textinfo='label+percent')
        st.plotly_chart(style_plot(fig),use_container_width=True)
    with right:
        attacks=pred.loc[pred.status=='KNOWN ATTACK','predicted_attack_type'].value_counts().head(12)
        if len(attacks):
            fig=px.bar(x=attacks.values,y=attacks.index,orientation='h',title='Most frequent predicted attacks',labels={'x':'Flows','y':'Attack type'},color_discrete_sequence=['#64b5f6'])
            fig.update_layout(yaxis={'categoryorder':'total ascending'})
            st.plotly_chart(style_plot(fig),use_container_width=True)
        else:
            st.info('No known attack predictions in this file.')
    st.caption('The status count is based on predictions only. Actual attack prevalence is unknown without ground-truth labels.')
with tabs[1]:
    st.subheader('Flow investigation')
    status_filter=st.multiselect('Filter by detection status', ['BENIGN','KNOWN ATTACK','SUSPICIOUS'],default=['KNOWN ATTACK','SUSPICIOUS'])
    view=pred.loc[pred.status.isin(status_filter)].copy()
    if 'Label' in raw.columns:
        view.insert(1,'true_label',raw.loc[view.index,'Label'].astype(str).values)
    st.caption(f'{len(view):,} matching flows · Showing up to 2,000 rows for interactive browsing. Full export available under Exports.')
    st.dataframe(view.head(2000),use_container_width=True,hide_index=True)
    st.subheader('Inspect a network flow')
    row=st.number_input('Flow number',min_value=1,max_value=n,value=1,step=1)
    st.json({'inference':{k:(round(float(v),6) if isinstance(v,(float,np.floating)) and np.isfinite(v) else str(v)) for k,v in pred.iloc[row-1].items()},
             'input_features':{k: ('Missing' if pd.isna(v) else float(v)) for k,v in raw.loc[raw.index[row-1],load_engine(profile, external_dir).feature_cols].items()}})
with tabs[2]:
    st.subheader('Isolation Forest — anomaly score diagnostics')
    st.caption('Higher anomaly scores indicate statistical unusualness, not proof of an attack.')
    if np.isfinite(pred.anomaly_score).any():
        threshold=float(load_engine(profile, external_dir).if_pre['threshold'])
        st.metric('1% FPR calibration threshold',f'{threshold:.6f}')
        hist_data = pred.sample(n=min(len(pred), 40000), random_state=42)
        fig=px.histogram(hist_data,x='anomaly_score',color='status',nbins=65,
            color_discrete_map={'BENIGN':'#36b39a','KNOWN ATTACK':'#fb7185','SUSPICIOUS':'#f8b454'},
            title='Distribution of anomaly scores')
        fig.add_vline(x=threshold,line_dash='dash',line_color='#facc15',annotation_text='Experimental threshold')
        st.plotly_chart(style_plot(fig,390),use_container_width=True)
        if len(pred) > len(hist_data):
            st.caption(f'Histogram shows a reproducible sample of {len(hist_data):,} from {len(pred):,} flows; counts and exported predictions use all flows.')
        st.write(f"**Flows above anomaly threshold:** {int(pred.anomaly_above_1pct_threshold.sum()):,} / {n:,}")
        if mode=='XGBoost Only':
            st.info('Anomaly scores are displayed for investigation only. They do not create alerts under the XGBoost-only default policy.')
    else:
        st.info('Anomaly scores are unavailable in 77-feature mode. In 78-feature mode, enable “Compute anomaly scores”.')
with tabs[3]:
    st.subheader('Evaluation (only when labels are provided)')
    if 'Label' not in raw.columns:
        st.info('No Label column detected. Evaluating predictions requires ground-truth labels.')
    else:
        true=raw['Label'].astype(str).str.strip()
        allowed=set(load_engine(profile, external_dir).class_names)
        unexpected=sorted(set(true.unique())-allowed)
        if unexpected:
            st.warning('Unknown class labels detected. Check label naming before evaluating: '+', '.join(unexpected[:12]))
        else:
            is_attack=true!='BENIGN'
            pred_alarm=pred.status!='BENIGN'
            tn=int((~is_attack&~pred_alarm).sum());fp=int((~is_attack&pred_alarm).sum())
            fn=int((is_attack&~pred_alarm).sum());tp=int((is_attack&pred_alarm).sum())
            m1,m2,m3,m4=st.columns(4)
            m1.metric('Attack recall',metric_pct(tp,tp+fn))
            m2.metric('Benign FPR',metric_pct(fp,fp+tn))
            m3.metric('Binary precision',metric_pct(tp,tp+fp))
            m4.metric('False alarms',f'{fp:,}')
            mat=confusion_matrix(is_attack,pred_alarm,labels=[False,True])
            fig=px.imshow(mat,text_auto=True,x=['Pred. BENIGN','Pred. ATTACK'],y=['True BENIGN','True ATTACK'],color_continuous_scale='Blues',title='Binary detection confusion matrix')
            st.plotly_chart(style_plot(fig),use_container_width=True)
            report=pd.DataFrame(classification_report(true,pred.xgboost_prediction,labels=load_engine(profile, external_dir).class_names,output_dict=True,zero_division=0)).T
            st.dataframe(report,use_container_width=True)
            st.caption('Multiclass metrics use XGBoost predictions. Binary metrics use the selected status policy.')
with tabs[4]:
    st.subheader('Download detection results')
    out=pd.concat([raw.reset_index(drop=True),pred.reset_index(drop=True)],axis=1)
    st.download_button('Download all predictions (CSV)',out.to_csv(index=False).encode('utf-8'),file_name='sentinelai_predictions.csv',mime='text/csv',use_container_width=True)
    only_alerts=out.loc[pred.status!='BENIGN']
    st.download_button(f'Download alerts ({len(only_alerts):,})',only_alerts.to_csv(index=False).encode('utf-8'),file_name='sentinelai_alerts.csv',mime='text/csv',use_container_width=True)
    st.caption('CSV exports include original input columns and the model output columns. Do not share sensitive network-flow data without authorization.')
