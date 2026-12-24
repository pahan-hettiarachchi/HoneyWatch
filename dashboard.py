"""
dashboard.py — Read-only Streamlit dashboard for HoneyWatch JSONL logs.

Keeps honeypot.py completely separate and dependency-free. Never executes or
renders attacker-supplied strings as raw HTML.

Run:
    streamlit run dashboard.py
"""

from pathlib import Path
from typing import Dict, List, Optional, Tuple
import json

import altair as alt
import pandas as pd
import streamlit as st

BASE_DIR = Path(__file__).resolve().parent
LIVE_LOG = BASE_DIR / "honeypot.jsonl"
SAMPLE_LOG = BASE_DIR / "sample_honeypot.jsonl"

EXPECTED_COLUMNS = [
    "time",
    "service",
    "ip",
    "port",
    "event",
    "username",
    "password",
    "data",
    "reason",
]

# Monochromatic minimalist slate/gray palette
CHARCOAL = "#1F2937"
SLATE = "#4B5563"
COOL_GRAY = "#9CA3AF"
GRID_GRAY = "#E5E7EB"
TEXT_MUTED = "#6B7280"
CARD_BG = "#FFFFFF"

st.set_page_config(
    page_title="HoneyWatch — Telemetry",
    page_icon="🛡️",
    layout="wide",
)

# Static CSS only — never interpolate log data into HTML.
st.markdown(
    """
    <style>
      .block-container {
        padding-top: 2rem;
        padding-bottom: 2.5rem;
        max-width: 1320px;
      }
      .hp-header {
        display: flex;
        justify-content: space-between;
        align-items: flex-end;
        padding-bottom: 1rem;
        margin-bottom: 1.25rem;
        border-bottom: 1px solid #E5E7EB;
        gap: 1rem;
        flex-wrap: wrap;
      }
      .hp-title {
        font-size: 1.65rem;
        font-weight: 600;
        color: #111827;
        letter-spacing: -0.02em;
        margin: 0;
        line-height: 1.2;
      }
      .hp-subtitle {
        font-size: 0.9rem;
        color: #6B7280;
        margin: 0.25rem 0 0 0;
      }
      .hp-pill {
        display: inline-block;
        padding: 0.28rem 0.7rem;
        font-size: 0.75rem;
        font-weight: 500;
        color: #374151;
        background: #FFFFFF;
        border: 1px solid #D1D5DB;
        border-radius: 999px;
      }
      .hp-section-label {
        font-size: 0.78rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: #6B7280;
        margin-bottom: 0.5rem;
      }
      [data-testid="stMetric"] {
        background: #FFFFFF;
        border: 1px solid #E5E7EB;
        border-radius: 10px;
        padding: 0.9rem 1.05rem;
        box-shadow: 0 1px 2px rgba(17, 24, 39, 0.03);
      }
      [data-testid="stMetricLabel"] {
        color: #6B7280;
        font-size: 0.78rem;
        font-weight: 500;
      }
      [data-testid="stMetricValue"] {
        color: #111827;
        font-size: 1.55rem;
        font-weight: 600;
        font-variant-numeric: tabular-nums;
      }
    </style>
    """,
    unsafe_allow_html=True,
)


def mask_secret(value: object) -> str:
    if value is None or pd.isna(value):
        return ""
    text = str(value)
    return "•" * min(len(text), 8) if text else ""


def _file_signature(path: Path) -> Tuple[int, int]:
    stat = path.stat()
    return (stat.st_mtime_ns, stat.st_size)


@st.cache_data(show_spinner=False)
def load_jsonl(path_str: str, mtime_ns: int, size_bytes: int) -> Tuple[pd.DataFrame, int]:
    del mtime_ns, size_bytes  # busts cache when the log file changes
    rows: List[Dict[str, object]] = []
    skipped = 0

    with open(path_str, "r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                skipped += 1
                continue
            if not isinstance(obj, dict):
                skipped += 1
                continue
            rows.append(obj)

    df = pd.DataFrame(rows)
    for col in EXPECTED_COLUMNS:
        if col not in df.columns:
            df[col] = None

    df = df[EXPECTED_COLUMNS + [c for c in df.columns if c not in EXPECTED_COLUMNS]]
    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["time"], utc=True, errors="coerce")
        df["service"] = df["service"].fillna("unknown").astype(str)
        df["event"] = df["event"].fillna("unknown").astype(str)
        df["ip"] = df["ip"].fillna("unknown").astype(str)
    else:
        df["timestamp"] = pd.Series(dtype="datetime64[ns, UTC]")

    return df, skipped


def pick_time_bucket(timestamps: pd.Series) -> Tuple[str, str]:
    valid = timestamps.dropna()
    if valid.empty:
        return "1h", "%H:%M"
    span_seconds = (valid.max() - valid.min()).total_seconds()
    if span_seconds <= 3600:
        return "5min", "%H:%M"
    if span_seconds <= 172800:
        return "1h", "%b %d %H:00"
    return "1D", "%b %d"


def style_minimal_chart(chart: alt.Chart) -> alt.Chart:
    return (
        chart.configure(background="transparent")
        .configure_view(strokeWidth=0)
        .configure_axis(
            labelColor=TEXT_MUTED,
            titleColor=TEXT_MUTED,
            labelFontSize=11,
            titleFontSize=11,
            gridColor=GRID_GRAY,
            domainColor=GRID_GRAY,
            tickColor=GRID_GRAY,
        )
        .configure_legend(
            labelColor=SLATE,
            titleColor=TEXT_MUTED,
            labelFontSize=11,
            titleFontSize=11,
            orient="top-right",
            direction="horizontal",
        )
    )


def horizontal_bar_chart(
    series: pd.Series,
    label_title: str,
    color: str = CHARCOAL,
    height: int = 230,
) -> Optional[alt.Chart]:
    clean = series.dropna().astype(str)
    clean = clean[clean != ""]
    if clean.empty:
        return None
    counts = clean.value_counts().head(8).reset_index()
    counts.columns = ["label", "count"]
    chart = (
        alt.Chart(counts)
        .mark_bar(cornerRadiusTopRight=4, cornerRadiusBottomRight=4, color=color, size=18)
        .encode(
            x=alt.X("count:Q", title=None, axis=alt.Axis(tickMinStep=1, grid=True)),
            y=alt.Y(
                "label:N",
                sort="-x",
                title=None,
                axis=alt.Axis(labelLimit=210, domain=False, ticks=False, grid=False),
            ),
            tooltip=[
                alt.Tooltip("label:N", title=label_title),
                alt.Tooltip("count:Q", title="Events"),
            ],
        )
        .properties(height=height)
    )
    return style_minimal_chart(chart)


def timeline_chart(df: pd.DataFrame) -> Optional[alt.Chart]:
    valid = df.dropna(subset=["timestamp"]).copy()
    if valid.empty:
        return None
    freq, fmt = pick_time_bucket(valid["timestamp"])
    valid["bucket"] = valid["timestamp"].dt.floor(freq)
    grouped = (
        valid.groupby(["bucket", "service"], as_index=False)
        .size()
        .rename(columns={"size": "count"})
    )
    grouped["label"] = grouped["bucket"].dt.strftime(fmt)

    chart = (
        alt.Chart(grouped)
        .mark_bar(cornerRadiusTopLeft=3, cornerRadiusTopRight=3)
        .encode(
            x=alt.X(
                "label:O",
                sort=list(grouped.sort_values("bucket")["label"].unique()),
                title=None,
                axis=alt.Axis(labelAngle=0, grid=False),
            ),
            y=alt.Y("count:Q", title=None, axis=alt.Axis(tickMinStep=1, grid=True)),
            color=alt.Color(
                "service:N",
                title=None,
                scale=alt.Scale(
                    domain=["telnet", "ssh", "unknown"],
                    range=[CHARCOAL, COOL_GRAY, "#D1D5DB"],
                ),
            ),
            tooltip=[
                alt.Tooltip("label:O", title="Window (UTC)"),
                alt.Tooltip("service:N", title="Service"),
                alt.Tooltip("count:Q", title="Events"),
            ],
        )
        .properties(height=240)
    )
    return style_minimal_chart(chart)


def service_donut_chart(df: pd.DataFrame) -> Optional[alt.Chart]:
    if df.empty:
        return None
    grouped = (
        df.groupby("service", as_index=False)
        .size()
        .rename(columns={"size": "count"})
    )
    chart = (
        alt.Chart(grouped)
        .mark_arc(innerRadius=54, outerRadius=86, padAngle=0.03, stroke=CARD_BG, strokeWidth=2)
        .encode(
            theta=alt.Theta("count:Q"),
            color=alt.Color(
                "service:N",
                title=None,
                scale=alt.Scale(
                    domain=["telnet", "ssh", "unknown"],
                    range=[CHARCOAL, COOL_GRAY, "#D1D5DB"],
                ),
            ),
            tooltip=[
                alt.Tooltip("service:N", title="Service"),
                alt.Tooltip("count:Q", title="Events"),
            ],
        )
        .properties(height=240)
    )
    return style_minimal_chart(chart)


def render_chart_card(title: str, chart: Optional[alt.Chart], empty_msg: str) -> None:
    with st.container(border=True):
        st.markdown(f'<div class="hp-section-label">{title}</div>', unsafe_allow_html=True)
        if chart is not None:
            st.altair_chart(chart, theme=None, width="stretch")
        else:
            st.caption(empty_msg)


def build_display_df(df: pd.DataFrame, mask_passwords: bool) -> pd.DataFrame:
    view = df[EXPECTED_COLUMNS].copy()
    if mask_passwords:
        view["password"] = view["password"].apply(mask_secret)
    if "timestamp" in df.columns:
        formatted = df["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        view["time"] = formatted.fillna(view["time"].astype(str))
    return view.sort_values("time", ascending=False, kind="stable")


def main() -> None:
    with st.sidebar:
        st.markdown("### Log Source")
        default_idx = 0 if LIVE_LOG.exists() else 1
        source_mode = st.radio(
            "Select log file",
            options=[
                "Live log (honeypot.jsonl)",
                "Sample log (sample_honeypot.jsonl)",
                "Custom path",
            ],
            index=default_idx,
            label_visibility="collapsed",
        )

        if source_mode == "Live log (honeypot.jsonl)":
            log_path = LIVE_LOG
        elif source_mode == "Sample log (sample_honeypot.jsonl)":
            log_path = SAMPLE_LOG
        else:
            raw_path = st.text_input("Path to JSONL file", value=str(LIVE_LOG))
            log_path = Path(raw_path).expanduser()

        if st.button("Refresh data", width="stretch"):
            st.rerun()

        st.divider()
        st.markdown("### Filters")

    if not log_path.exists():
        st.title("HoneyWatch")
        st.warning(f"Log file not found: `{log_path}`")
        st.info(
            "Run `python honeypot.py` to create `honeypot.jsonl`, or switch the "
            "sidebar to **Sample log (sample_honeypot.jsonl)** to preview charts."
        )
        return

    try:
        mtime_ns, size_bytes = _file_signature(log_path)
        df, skipped = load_jsonl(str(log_path), mtime_ns, size_bytes)
    except OSError as exc:
        st.title("HoneyWatch")
        st.error(f"Could not read `{log_path}`: {exc}")
        return

    with st.sidebar:
        services = sorted(df["service"].unique().tolist()) if not df.empty else []
        events = sorted(df["event"].unique().tolist()) if not df.empty else []
        selected_services = st.multiselect("Service", options=services, default=services)
        selected_events = st.multiselect("Event type", options=events, default=events)
        search_query = st.text_input(
            "Search IP, username, banner, or reason",
            placeholder="e.g. 198.51.100 or root",
        ).strip()
        mask_passwords = st.toggle(
            "Mask passwords",
            value=False,
            help="Hide captured passwords before sharing screenshots or exports.",
        )

    # Filter with regex=False so attacker characters never break pandas
    filtered = df.copy()
    if not filtered.empty:
        filtered = filtered[
            filtered["service"].isin(selected_services)
            & filtered["event"].isin(selected_events)
        ]
        if search_query:
            searchable = ["ip", "username", "data", "reason", "service", "event"]
            mask = pd.Series(False, index=filtered.index)
            for col in searchable:
                mask = mask | filtered[col].fillna("").astype(str).str.contains(
                    search_query, case=False, regex=False, na=False
                )
            filtered = filtered[mask]

    st.markdown(
        f"""
        <div class="hp-header">
          <div>
            <h1 class="hp-title">HoneyWatch</h1>
            <p class="hp-subtitle">Read-only telemetry for fake SSH &amp; Telnet sessions</p>
          </div>
          <span class="hp-pill">{len(filtered)} events loaded</span>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.caption(
        f"Source: `{log_path.name}`"
        + (f" · Skipped {skipped} invalid line(s)" if skipped else "")
    )

    if df.empty:
        st.info(
            "The log file is empty right now. Connect to SSH (`2222`) or Telnet (`2323`), "
            "or switch to **Sample log (sample_honeypot.jsonl)** in the sidebar."
        )
        return

    if filtered.empty:
        st.info("No events match the current filters.")
        return

    # Row 1 — KPI cards
    connections = int((filtered["event"] == "connect").sum())
    unique_ips = int(filtered["ip"].nunique())
    login_attempts = int((filtered["event"] == "login_attempt").sum())
    banners = int((filtered["event"] == "client_banner").sum())

    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Total Events", len(filtered))
    k2.metric("Connections", connections)
    k3.metric("Unique IPs", unique_ips)
    k4.metric("Login Attempts", login_attempts)
    k5.metric("SSH Banners", banners)

    st.write("")

    # Row 2 — Activity timeline + Service split
    col_tl, col_svc = st.columns([2.2, 1])
    with col_tl:
        render_chart_card(
            "Activity Timeline (UTC)",
            timeline_chart(filtered),
            "No timestamped events available.",
        )
    with col_svc:
        render_chart_card(
            "Service Split",
            service_donut_chart(filtered),
            "No service events available.",
        )

    st.write("")

    # Row 3 — Top IPs & Top Usernames
    login_df = filtered[filtered["event"] == "login_attempt"]
    banner_df = filtered[filtered["event"] == "client_banner"]

    c_ip, c_user = st.columns(2)
    with c_ip:
        render_chart_card(
            "Top Source IPs",
            horizontal_bar_chart(filtered["ip"], "IP Address", color=CHARCOAL),
            "No IP data available.",
        )
    with c_user:
        render_chart_card(
            "Top Telnet Usernames",
            horizontal_bar_chart(login_df["username"], "Username", color=SLATE),
            "No Telnet login attempts recorded yet.",
        )

    st.write("")

    # Row 4 — Top Passwords & SSH Client Banners
    c_pass, c_ban = st.columns(2)
    with c_pass:
        if mask_passwords:
            render_chart_card(
                "Top Telnet Passwords (Masked)",
                None,
                "Password masking is enabled. Turn off 'Mask passwords' in the sidebar to view counts.",
            )
        else:
            render_chart_card(
                "Top Telnet Passwords",
                horizontal_bar_chart(login_df["password"], "Password", color=COOL_GRAY),
                "No Telnet login attempts recorded yet.",
            )
    with c_ban:
        render_chart_card(
            "Top SSH Client Banners",
            horizontal_bar_chart(banner_df["data"], "Client Banner", color=SLATE),
            "No SSH client banners recorded yet.",
        )

    st.write("")

    # Row 5 — Tables & sidebar exports
    display_df = build_display_df(filtered, mask_passwords=mask_passwords)

    with st.sidebar:
        st.divider()
        st.markdown("### Export")
        st.download_button(
            "Download CSV",
            data=display_df.to_csv(index=False).encode("utf-8"),
            file_name="honeywatch-events.csv",
            mime="text/csv",
            width="stretch",
        )
        export_records = filtered[EXPECTED_COLUMNS].copy()
        if mask_passwords:
            export_records["password"] = export_records["password"].apply(mask_secret)
        clean_records = [
            {k: v for k, v in rec.items() if pd.notna(v)}
            for rec in export_records.to_dict(orient="records")
        ]
        jsonl_bytes = "\n".join(
            json.dumps(rec, default=str) for rec in clean_records
        ).encode("utf-8")
        st.download_button(
            "Download JSONL",
            data=jsonl_bytes,
            file_name="honeywatch-filtered.jsonl",
            mime="application/x-ndjson",
            width="stretch",
        )

    tab_events, tab_creds, tab_endings = st.tabs(
        ["Event Log", "Credential Pairs", "Session Endings"]
    )

    with tab_events:
        st.dataframe(display_df, hide_index=True, width="stretch")

    with tab_creds:
        if login_df.empty:
            st.caption("No Telnet login attempts in the current selection.")
        else:
            creds = login_df[["username", "password"]].copy()
            creds["username"] = creds["username"].fillna("").astype(str)
            creds["password"] = creds["password"].fillna("").astype(str)
            if mask_passwords:
                creds["password"] = creds["password"].apply(mask_secret)
            pairs = (
                creds.groupby(["username", "password"], as_index=False)
                .size()
                .rename(columns={"size": "attempts"})
                .sort_values("attempts", ascending=False)
            )
            st.dataframe(pairs, hide_index=True, width="stretch")

    with tab_endings:
        ended_df = filtered[filtered["event"] == "ended"].copy()
        if ended_df.empty:
            st.caption(
                "No abnormal session endings (`TimeoutError`, `ConnectionError`, `ValueError`) recorded."
            )
        else:
            reasons = (
                ended_df.groupby("reason", dropna=False, as_index=False)
                .agg(events=("ip", "size"), unique_ips=("ip", "nunique"))
                .sort_values("events", ascending=False)
            )
            st.dataframe(reasons, hide_index=True, width="stretch")


if __name__ == "__main__":
    main()