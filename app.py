import streamlit as st
import pandas as pd
import plotly.express as px
import os

from ai_engine import process_batch

# Paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CSV_PATH = os.path.join(BASE_DIR, "hybrid_soc_triage.csv")

st.set_page_config(page_title="AI SOC Command", layout="wide")
st.title("🛡️ Enterprise AI SOC Command Center")

# --- 1. ROBUST DATA LOADING ---
def load_data():
    if os.path.exists(CSV_PATH):
        df = pd.read_csv(CSV_PATH)
        # Ensure analyst columns exist and have no NaNs
        for col in ['analyst_reason', 'analyst_decision']:
            if col not in df.columns:
                df[col] = "Pending" if col == 'analyst_decision' else "None"
            df[col] = df[col].fillna("Pending" if col == 'analyst_decision' else "None").astype(str)
        return df
    return None

# Initialize Session State
if 'master_df' not in st.session_state:
    st.session_state.master_df = load_data()

# --- 2. SIDEBAR (CONTROLS & DOWNLOADING) ---
st.sidebar.header("🛠️ SOC Operations")

# Evaluation Button
if st.sidebar.button("🚀 Run Batch Evaluation", use_container_width=True):
    with st.spinner("AI Engine analyzing traffic..."):
        process_batch()
        st.session_state.master_df = load_data()
    st.rerun()

st.sidebar.divider()

# REPORT DOWNLOADING (Moved to top of sidebar for visibility)
st.sidebar.header("📂 Reporting Center")
if st.session_state.master_df is not None:
    csv_bytes = st.session_state.master_df.to_csv(index=False).encode('utf-8')
    st.sidebar.download_button(
        label="📥 Download Full Report",
        data=csv_bytes,
        file_name="SOC_Triage_Final_Report.csv",
        mime="text/csv",
        use_container_width=True
    )
    
    # Quick filter for High Risk
    high_risk = st.session_state.master_df[st.session_state.master_df['severity_level'].isin(['CRITICAL', 'HIGH'])]
    st.sidebar.download_button(
        label="⚠️ Download High-Risk Only",
        data=high_risk.to_csv(index=False).encode('utf-8'),
        file_name="Critical_Alert_Report.csv",
        mime="text/csv",
        use_container_width=True
    )
else:
    st.sidebar.info("No data available to download.")

# --- 3. MAIN DASHBOARD ---
if st.session_state.master_df is not None:
    df = st.session_state.master_df

    # Metrics (Reducing numbers logic)
    pending_df = df[df['analyst_decision'] == "Pending"]
    resolved_count = len(df[df['analyst_decision'] != "Pending"])

    st.subheader("📢 Operational Intelligence Feed")
    m1, m2, m3, m4 = st.columns(4)
    m1.error(f"### {len(pending_df[pending_df['severity_level']=='CRITICAL'])}\n**Active Critical**")
    m2.warning(f"### {len(pending_df[pending_df['severity_level']=='HIGH'])}\n**Active High**")
    m3.info(f"### {len(pending_df[pending_df['severity_level']=='MEDIUM'])}\n**Active Medium**")
    m4.success(f"### {resolved_count}\n**Resolved**")

    # Threat Narrative
    st.divider()
    inf1, inf2 = st.columns([2, 1])
    with inf1:
        st.markdown("#### 🚨 Detected Threats")
        if not pending_df.empty and 'is_outlier' in pending_df.columns:
            threat_counts = pending_df[pending_df['is_outlier']]['threat_type'].value_counts()
            for threat, count in threat_counts.items():
                if threat != "Baseline Activity":
                    st.write(f"🚩 **{count} {threat} detected**")
        else:
            st.write("✅ **Queue is currently clear.**")
    
    with inf2:
        st.markdown("#### 📍 System Hotspots")
        if not pending_df.empty and 'Source_File' in pending_df.columns:
            st.write(f"🔥 **Highest Source:** {pending_df['Source_File'].mode()[0]}")
        else:
            st.write("🟢 **Environment Stable.**")

    # --- 4. THE WORKSPACE TABS ---
    st.divider()
    t1, t2, t3 = st.tabs(["🕵️ Analyst Triage", "📊 Visual Analytics", "📋 Detailed Logs"])

    with t1:
        # Columns to show (Dynamic Evidence)
        exclude = ['base_severity', 'severity_level', 'threat_type', 'is_outlier', 'cluster_id', 'analyst_decision', 'analyst_reason', 'Source_File']
        evidence_cols = [c for c in df.columns if c not in exclude]
        priority_keywords = ['ip', 'port', 'proto', 'byte', 'dur', 'packet', 'addr', 'host']
        final_evidence = ([c for c in evidence_cols if any(k in c.lower() for k in priority_keywords)] + evidence_cols)[:8]
        triage_cols = ['base_severity', 'severity_level', 'threat_type'] + list(dict.fromkeys(final_evidence)) + ['analyst_decision', 'analyst_reason']

        # THE DATA EDITOR
        edited_df = st.data_editor(
            df[triage_cols].sort_values('base_severity', ascending=False),
            column_config={
                "base_severity": st.column_config.NumberColumn("Score", format="%d"),
                "analyst_decision": st.column_config.SelectboxColumn("Status", options=["Pending", "True Positive", "False Positive", "Resolved"]),
                "analyst_reason": st.column_config.TextColumn("Notes", width="large")
            }, 
            use_container_width=True, 
            key="soc_editor_final"
        )

        # SAVE / AUTO-REFRESH
        if st.button("💾 Commit Triage Changes", use_container_width=True):
            # Update the master dataframe with changes from the editor
            st.session_state.master_df.update(edited_df)
            st.session_state.master_df.to_csv(CSV_PATH, index=False)
            st.success("Changes Saved! Updating Dashboard...")
            st.rerun()

    with t2:
        st.subheader("Threat Intelligence Breakdown")
        # Ensure we have data to plot
        if 'is_outlier' in df.columns and df['is_outlier'].any():
            g1, g2 = st.columns(2)
            with g1:
                pie_fig = px.pie(df[df['is_outlier']], names='threat_type', title="Attack Distribution", hole=0.4)
                st.plotly_chart(pie_fig, use_container_width=True)
            with g2:
                bar_fig = px.bar(df[df['is_outlier']]['Source_File'].value_counts().reset_index(), x='count', y='Source_File', orientation='h', title="Incidents by Source", color='count', color_continuous_scale='Reds')
                st.plotly_chart(bar_fig, use_container_width=True)
        else:
            st.info("No anomalous data available to visualize. Run evaluation or adjust triage status.")

    with t3:
        st.subheader("Complete Technical Log View")
        st.dataframe(df, use_container_width=True)

else:
    st.info("System Initialized. Click 'Run Batch Evaluation' in the sidebar to load network logs.")