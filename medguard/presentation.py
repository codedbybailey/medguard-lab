"""Shared visual language for the local SOC interface."""
import streamlit as st

SEVERITIES = ("Critical", "High", "Medium", "Low")
SEVERITY_COLORS = {"Critical": "#ff7891", "High": "#ffb36b", "Medium": "#f0d36b", "Low": "#7dcaff"}
SEVERITY_LABELS = {"Critical": "◆ Critical", "High": "▲ High", "Medium": "● Medium", "Low": "○ Low"}
PAGE_DESCRIPTIONS = {
    "Overview": "Monitor activity, prioritize findings, and move into investigation.",
    "Event Explorer": "Search the audit trail and export the evidence you need.",
    "Threat Detection": "Understand rule coverage, triage guidance, and sources of noise.",
    "Access Control": "Review least privilege and simulate a resource access decision.",
    "Alert Management": "Prioritize findings, inspect evidence, and track investigation progress.",
    "Incident Reports": "Review and export a structured investigation report.",
    "Security Learning Center": "Explore the security concepts behind this fictional healthcare lab.",
}


def apply_styles():
    # Static CSS only: event and account data never enter HTML templates.
    st.markdown("""<style>
    .stApp { font-family: 'Source Sans Pro', sans-serif; }
    .block-container { max-width: 1440px; padding-top: 2rem; padding-bottom: 3rem; }
    h1 { letter-spacing: -.035em; font-size: 2.15rem !important; }
    h2 { letter-spacing: -.02em; }
    h3 { font-size: 1.12rem !important; }
    [data-testid="stSidebar"] { border-right: 1px solid #29394e; }
    [data-testid="stMetric"] { background: #152238; border: 1px solid #304158;
        border-radius: 10px; padding: 1rem; height: 100%; }
    [data-testid="stMetricLabel"] { color: #bac9db; }
    [data-testid="stMetricValue"] { font-variant-numeric: tabular-nums; }
    [data-testid="stCaptionContainer"] { color: #b6c5d8; }
    [data-testid="stDataFrame"] { border: 1px solid #304158; border-radius: 8px; }
    [data-testid="stSidebarNav"] a[aria-current="page"] { background: #20394b; }
    button:focus-visible, a:focus-visible, input:focus-visible {
        outline: 2px solid #20d9c2 !important; outline-offset: 3px; }
    @media (max-width: 760px) {
        .block-container { padding: 1.25rem 1rem 2rem; }
        [data-testid="stHorizontalBlock"] { flex-wrap: wrap; gap: .75rem; }
        [data-testid="stHorizontalBlock"] > [data-testid="stColumn"] {
            min-width: min(100%, 280px); flex: 1 1 280px; }
        h1 { font-size: 1.8rem !important; }
        [data-testid="stMetric"] { padding: .75rem; }
    }
    </style>""", unsafe_allow_html=True)


def style_chart(fig, *, height=300):
    fig.update_layout(
        template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Arial, sans-serif", size=13, color="#dce6f2"),
        margin=dict(l=12, r=20, t=12, b=25), height=height,
        hoverlabel=dict(bgcolor="#203047", font_color="#ffffff"),
        legend=dict(orientation="h", y=1.15, x=0, title_text=""),
    )
    fig.update_xaxes(showgrid=False, zeroline=False, automargin=True)
    fig.update_yaxes(gridcolor="#29394e", zeroline=False, automargin=True)
    return fig


def severity_style(value):
    color = SEVERITY_COLORS.get(value.removeprefix("◆ ").removeprefix("▲ ").removeprefix("● ").removeprefix("○ "), "#edf4ff")
    return f"color: {color}; font-weight: 700"
