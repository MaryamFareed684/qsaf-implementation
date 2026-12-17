import streamlit as st
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from domains.domain1_prompt_injection.dashboard_section import render_domain1_tab
from domains.domain2_role_context.dashboard_section import render_domain2_tab
from domains.domain3_plugin_abuse.dashboard_section import render_domain3_tab
from domains.domain4_output_risk.dashboard_section import render_domain4_tab
from domains.domain6_payload_integrity.dashboard_section import render_domain6_tab
from domains.domain7_source_attribution_rag.dashboard_section import render_domain7_tab
from domains.domain8_data_governance.dashboard_section import render_domain8_tab
from domains.domain10_cognitive_resilience.dashboard_section import render_domain10_tab

st.set_page_config(page_title="QSAF Dashboard", layout="centered")
st.title("QSAF — Live Control Dashboard")

tab1, tab2, tab3, tab4, tab6, tab7, tab8, tab10 = st.tabs([
    "Domain 1: Prompt Injection",
    "Domain 2: Role/Context",
    "Domain 3: Plugin Abuse",
    "Domain 4: Output Risk",
    "Domain 6: Payload Integrity",
    "Domain 7: Source Attribution",
    "Domain 8: Data Governance",
    "Domain 10: Cognitive Resilience",
])

with tab1:
    render_domain1_tab()

with tab2:
    render_domain2_tab()

with tab3:
    render_domain3_tab()

with tab4:
    render_domain4_tab()

with tab6:
    render_domain6_tab()

with tab7:
    render_domain7_tab()

with tab8:
    render_domain8_tab()

with tab10:
    render_domain10_tab()