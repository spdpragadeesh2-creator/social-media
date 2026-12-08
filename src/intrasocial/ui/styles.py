"""Mobile-friendly professional CSS styling for Streamlit (no emojis)."""

RESPONSIVE_CSS = """
<style>
    :root {
        --bg-page: #f8fafc;
        --bg-card: #ffffff;
        --border-subtle: #e2e8f0;
        --text-primary: #0f172a;
        --text-muted: #475569;
        --accent-primary: #1d4ed8;
        --accent-soft: #eff6ff;
        --success-bg: #ecfdf5;
        --success-fg: #065f46;
    }

    .stApp {
        background-color: var(--bg-page);
        color: var(--text-primary);
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    }

    .block-container {
        max-width: 880px;
        padding-top: 1.5rem;
        padding-bottom: 3rem;
        padding-left: 1.25rem;
        padding-right: 1.25rem;
    }

    /* Touch-friendly, high-contrast controls across light and dark OS themes */
    .stButton > button,
    [data-testid="stFormSubmitButton"] > button,
    [data-testid="baseButton-secondary"],
    [data-testid="stBaseButton-secondary"] {
        min-height: 44px;
        border-radius: 8px;
        font-weight: 600;
        font-size: 0.92rem;
        background-color: #ffffff !important;
        color: #0f172a !important;
        border: 1px solid #cbd5e1 !important;
        transition: background-color 0.15s ease, border-color 0.15s ease, color 0.15s ease;
    }

    .stButton > button:hover,
    [data-testid="stFormSubmitButton"] > button:hover,
    [data-testid="baseButton-secondary"]:hover,
    [data-testid="stBaseButton-secondary"]:hover {
        background-color: #f1f5f9 !important;
        color: #0f172a !important;
        border-color: #94a3b8 !important;
    }

    .stButton > button[kind="primary"],
    [data-testid="baseButton-primary"],
    [data-testid="stBaseButton-primary"],
    [data-testid="stFormSubmitButton"] > button[kind="primaryFormSubmit"],
    [data-testid="stFormSubmitButton"] > button[kind="primary"] {
        background-color: #1d4ed8 !important;
        color: #ffffff !important;
        border: 1px solid #1d4ed8 !important;
    }

    .stButton > button[kind="primary"]:hover,
    [data-testid="baseButton-primary"]:hover,
    [data-testid="stBaseButton-primary"]:hover,
    [data-testid="stFormSubmitButton"] > button[kind="primaryFormSubmit"]:hover,
    [data-testid="stFormSubmitButton"] > button[kind="primary"]:hover {
        background-color: #1e40af !important;
        color: #ffffff !important;
        border-color: #1e40af !important;
    }

    .stButton > button p,
    [data-testid="stFormSubmitButton"] > button p {
        color: inherit !important;
    }

    .stTextInput input,
    .stTextArea textarea,
    .stSelectbox div[data-baseweb="select"] > div {
        border-radius: 8px !important;
        min-height: 42px;
        background-color: #ffffff !important;
        color: #0f172a !important;
        border-color: #cbd5e1 !important;
    }

    [data-testid="stExpander"] details,
    [data-testid="stExpander"] summary {
        background-color: #ffffff !important;
        color: #0f172a !important;
        border-radius: 8px;
    }

    [data-testid="stTabs"] button[role="tab"] {
        color: #475569 !important;
        font-weight: 600;
    }

    [data-testid="stTabs"] button[role="tab"][aria-selected="true"] {
        color: #1d4ed8 !important;
    }

    .intra-header {
        background: var(--bg-card);
        border: 1px solid var(--border-subtle);
        border-radius: 10px;
        padding: 1rem 1.25rem;
        margin-bottom: 1rem;
    }

    .intra-brand {
        font-size: 1.3rem;
        font-weight: 700;
        letter-spacing: -0.02em;
        color: var(--text-primary);
        margin: 0;
    }

    .intra-subtitle {
        font-size: 0.85rem;
        color: var(--text-muted);
        margin-top: 0.2rem;
    }

    .intra-badge {
        display: inline-block;
        padding: 0.18rem 0.55rem;
        border-radius: 999px;
        font-size: 0.72rem;
        font-weight: 600;
        letter-spacing: 0.03em;
        text-transform: uppercase;
        background: var(--accent-soft);
        color: var(--accent-primary);
        border: 1px solid #bfdbfe;
        margin-right: 0.35rem;
    }

    .intra-badge-sec {
        display: inline-block;
        padding: 0.18rem 0.55rem;
        border-radius: 999px;
        font-size: 0.72rem;
        font-weight: 600;
        letter-spacing: 0.03em;
        text-transform: uppercase;
        background: var(--success-bg);
        color: var(--success-fg);
        border: 1px solid #a7f3d0;
    }

    .intra-msg-bubble-in {
        background: #f1f5f9;
        border: 1px solid var(--border-subtle);
        border-radius: 10px;
        padding: 0.75rem 1rem;
        margin-bottom: 0.6rem;
        max-width: 88%;
    }

    .intra-msg-bubble-out {
        background: #eff6ff;
        border: 1px solid #bfdbfe;
        border-radius: 10px;
        padding: 0.75rem 1rem;
        margin-bottom: 0.6rem;
        margin-left: auto;
        max-width: 88%;
    }

    .intra-meta {
        font-size: 0.78rem;
        color: var(--text-muted);
        margin-bottom: 0.25rem;
    }

    @media (max-width: 768px) {
        .block-container {
            padding-top: 0.75rem;
            padding-left: 0.75rem;
            padding-right: 0.75rem;
        }
        .intra-header {
            padding: 0.85rem 1rem;
        }
        .intra-msg-bubble-in, .intra-msg-bubble-out {
            max-width: 100%;
        }
    }
</style>
"""
