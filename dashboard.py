"""IR-NwIDF dashboard (Streamlit).

Pages
  Live Alerts   - newest incident banner, KPIs, auto-refreshing alert feed
  Incident View - for one incident: impacted nodes, SHAP explanation, mitigation
  History       - searchable incident table and attack distribution

Run:  streamlit run dashboard.py
"""

import json
from datetime import datetime

import pandas as pd
import pyodbc
import streamlit as st
import streamlit.components.v1 as components

import config

st.set_page_config(
    page_title="IR-NwIDF Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

REFRESH_SECONDS = 5
SEVERITY_ICON = {"critical": "🔴", "high": "🔴", "medium": "🟠", "low": "🟡"}
ROLE_COLOR = {"attacker": "#f5a524", "target": "#e5484d", "other": "#cfd8e3"}

st.markdown(
    """
    <style>
    .stApp { background:#f7f9fc; }
    .kpi { background:#fff; border:1px solid #e5eaf0; border-radius:10px; padding:16px; }
    .kpi-label { color:#6b7785; font-size:13px; }
    .kpi-value { color:#17324d; font-size:28px; font-weight:700; margin-top:6px; }
    .alert { background:#fdecec; border-left:6px solid #e5484d; border-radius:8px;
             padding:14px 18px; margin-bottom:14px; color:#5c1a1a; }
    .alert b { font-size:18px; }
    .calm { background:#eaf6ee; border-left:6px solid #2e9e5b; border-radius:8px;
            padding:14px 18px; margin-bottom:14px; color:#17402a; }
    </style>
    """,
    unsafe_allow_html=True,
)


# ============================================================
# DATABASE
# ============================================================

def query(sql, params=()):
    """Run a SELECT and return (DataFrame, error_text)."""
    conn = None
    try:
        conn = pyodbc.connect(config.connection_string(), timeout=config.DB_TIMEOUT)
        return pd.read_sql(sql, conn, params=list(params)), None
    except Exception as error:  # surfaced in the UI, never crashes the page
        return pd.DataFrame(), str(error)
    finally:
        if conn is not None:
            conn.close()


@st.cache_data(ttl=REFRESH_SECONDS)
def load_incidents(limit=500):
    """Newest activity first. Falls back if LastSeen/HitCount are not added yet."""
    frame, error = query(
        f"""SELECT TOP {int(limit)} IncidentID, AttackType, SourceIP, DestinationIP,
                   Severity, Confidence, Description, Timestamp,
                   ISNULL(LastSeen, Timestamp) AS LastSeen, ISNULL(HitCount, 1) AS HitCount
            FROM Incidents ORDER BY ISNULL(LastSeen, Timestamp) DESC"""
    )
    if error is None:
        return frame, None
    frame, error = query(
        f"""SELECT TOP {int(limit)} IncidentID, AttackType, SourceIP, DestinationIP,
                   Severity, Confidence, Description, Timestamp,
                   Timestamp AS LastSeen, 1 AS HitCount
            FROM Incidents ORDER BY Timestamp DESC"""
    )
    return frame, error


@st.cache_data(ttl=REFRESH_SECONDS)
def load_twin(incident_id):
    return query(
        """SELECT TOP 1 AffectedNodes, ImpactPath, SimulationTime
           FROM DigitalTwinResults WHERE IncidentID = ?
           ORDER BY TwinResultID DESC""",
        (int(incident_id),),
    )


@st.cache_data(ttl=REFRESH_SECONDS)
def load_shap(incident_id):
    return query(
        """SELECT TOP 1 Prediction, Confidence, ShapExplanation
           FROM DetectionResults
           WHERE IncidentID = ? AND ShapExplanation IS NOT NULL""",
        (int(incident_id),),
    )


@st.cache_data(ttl=REFRESH_SECONDS)
def load_mitigation(incident_id):
    return query(
        """SELECT Priority, Action, Detail, Target, Status
           FROM Mitigations WHERE IncidentID = ? ORDER BY Priority""",
        (int(incident_id),),
    )


@st.cache_data(ttl=60)
def load_memory(attack_type):
    return query(
        """SELECT TOP 1 PatternDescription, KeyFeatures, OccurrenceCount
           FROM AttackPatterns WHERE AttackType = ?""",
        (attack_type,),
    )


# ============================================================
# HELPERS
# ============================================================

def confidence_pct(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "N/A"
    return f"{number * 100 if number <= 1 else number:.1f}%"


def is_attack(frame):
    return ~frame["AttackType"].astype(str).str.lower().eq("normal")


def parse_json(text, default):
    try:
        return json.loads(text) if text else default
    except (TypeError, ValueError):
        return default


def kpi(column, label, value):
    column.markdown(
        f'<div class="kpi"><div class="kpi-label">{label}</div>'
        f'<div class="kpi-value">{value}</div></div>',
        unsafe_allow_html=True,
    )


def incident_label(row):
    return (
        f"#{row['IncidentID']}  {row['AttackType']}  "
        f"{row['SourceIP']} → {row['DestinationIP']}"
    )


def topology_dot(source, destination, path, affected):
    """Attack path plus the other nodes seen on the same network segment."""
    names = set(path) | {node["ip"] for node in affected} | {source, destination}
    lines = [
        'digraph G { rankdir=LR; nodesep=0.4; ranksep=0.9; '
        'node [shape=box, style="filled,rounded", fontname=Helvetica, '
        'fontsize=11, margin="0.15,0.08"];'
    ]
    for ip in names:
        role = "attacker" if ip == source else "target" if ip == destination else "other"
        label = ip + ("\\n(attacker)" if role == "attacker" else "\\n(target)" if role == "target" else "")
        border = "#e5484d" if role == "attacker" else "#333333"
        lines.append(f'"{ip}" [label="{label}", fillcolor="{ROLE_COLOR[role]}", color="{border}"];')
    route = path if len(path) > 1 else [source, destination]
    for a, b in zip(route, route[1:]):
        lines.append(f'"{a}" -> "{b}" [color="#e5484d", penwidth=2];')
    # other nodes share the segment with the target
    for ip in names - set(route):
        lines.append(f'"{destination}" -> "{ip}" [style=dashed, color="#999999", arrowhead=none];')
    lines.append("}")
    return "\n".join(lines)


# ============================================================
# ANIMATED ATTACK PATH
# ============================================================

ANIMATION_HTML = r'''<div style="font-family:'Segoe UI',Helvetica,Arial,sans-serif;">
<div style="position:relative;border-radius:12px;overflow:hidden;background:#0b1626;">
<canvas id="c" style="width:100%;height:420px;display:block"></canvas>
<div style="position:absolute;right:12px;top:10px;display:flex;gap:8px">
<button id="replay" style="background:#1b3350;color:#dce8f5;border:1px solid #2f4d70;border-radius:8px;padding:5px 12px;cursor:pointer;font-size:12px">&#8635; Replay</button>
<button id="pause" style="background:#1b3350;color:#dce8f5;border:1px solid #2f4d70;border-radius:8px;padding:5px 12px;cursor:pointer;font-size:12px">&#10074;&#10074; Pause</button>
</div>
</div>
</div>
<script>
const D = __DATA__;
const cv = document.getElementById('c');
const ctx = cv.getContext('2d');
const H = 420;
let W = 0, ax = 0, tx = 0, ox = 0, cy = 0, others = [];
const NODE_R = 26;

function resize() {
  const dpr = window.devicePixelRatio || 1;
  W = cv.clientWidth || 900;
  cv.width = W * dpr;
  cv.height = H * dpr;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ax = W * 0.12; tx = W * 0.46; ox = W * 0.86; cy = H / 2 + 8;
  const shown = D.others.slice(0, 8);
  const m = shown.length;
  others = shown.map((o, i) => ({
    ip: o.ip, packets: o.packets,
    y: m === 1 ? cy : 90 + i * ((H - 150) / (m - 1))
  }));
}

/* ---------- attack patterns: when each dot leaves, how long it travels, where it lands ---------- */
function buildSchedule(p) {
  const dots = [];
  let caption = '';
  if (p === 'scan') {
    caption = 'Many probes, each aimed at a different port';
    for (let i = 0; i < 16; i++) dots.push({t0: 0.35 + i * 0.3, dur: 0.75, off: (((i * 37) % 9) - 4) * 8, r: 4.5});
  } else if (p === 'flood') {
    caption = 'A dense, fast stream of traffic against one victim';
    for (let i = 0; i < 70; i++) dots.push({t0: 0.3 + i * 0.07, dur: 0.55, off: (((i * 13) % 5) - 2) * 3, r: 3.6});
  } else if (p === 'brute') {
    caption = 'Repeated bursts of attempts at the same service';
    for (let b = 0; b < 4; b++) for (let k = 0; k < 4; k++) dots.push({t0: 0.4 + b * 1.5 + k * 0.14, dur: 0.6, off: 0, r: 5.5});
  } else if (p === 'web') {
    caption = 'A steady series of requests to the web service';
    for (let i = 0; i < 14; i++) dots.push({t0: 0.4 + i * 0.38, dur: 0.9, off: ((i % 3) - 1) * 6, r: 5});
  } else if (p === 'infil') {
    caption = 'Entry into the network, then movement towards other machines';
    dots.push({t0: 0.4, dur: 1.6, off: 0, r: 8});
  } else {
    caption = 'Suspicious traffic towards the target';
    for (let i = 0; i < 6; i++) dots.push({t0: 0.4 + i * 0.6, dur: 0.9, off: 0, r: 5});
  }
  let endA = 0;
  dots.forEach(d => { endA = Math.max(endA, d.t0 + d.dur); });
  endA += 0.5;
  const spread = others.map((o, j) => ({t0: endA + 0.5 + j * 0.3, dur: 1.1, j: j}));
  let endB = endA + 1.2;
  spread.forEach(s => { endB = Math.max(endB, s.t0 + s.dur + 0.6); });
  return {dots: dots, spread: spread, startB: endA, total: endB + 1.8, caption: caption};
}

let S = null;
function rebuild() { resize(); S = buildSchedule(D.pattern); }

/* ---------- drawing helpers ---------- */
function clamp(x, a, b) { return Math.max(a, Math.min(b, x)); }

function glowCircle(x, y, r, color, blur) {
  ctx.save();
  ctx.shadowColor = color; ctx.shadowBlur = blur;
  ctx.fillStyle = color;
  ctx.beginPath(); ctx.arc(x, y, r, 0, Math.PI * 2); ctx.fill();
  ctx.restore();
}

function drawNode(x, y, stroke, glow, ip, sub, tag) {
  ctx.save();
  if (glow > 0.02) { ctx.shadowColor = stroke; ctx.shadowBlur = 8 + 26 * glow; }
  ctx.fillStyle = '#12243b';
  ctx.strokeStyle = stroke;
  ctx.lineWidth = 2.5;
  ctx.beginPath(); ctx.arc(x, y, NODE_R, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
  ctx.restore();
  /* small monitor glyph */
  ctx.save();
  ctx.strokeStyle = stroke; ctx.lineWidth = 2;
  ctx.strokeRect(x - 10, y - 9, 20, 13);
  ctx.beginPath(); ctx.moveTo(x - 6, y + 10); ctx.lineTo(x + 6, y + 10); ctx.moveTo(x, y + 4); ctx.lineTo(x, y + 10); ctx.stroke();
  ctx.restore();
  ctx.textAlign = 'center';
  ctx.fillStyle = '#e6eef8'; ctx.font = '600 12px Segoe UI, Arial, sans-serif';
  ctx.fillText(ip, x, y + NODE_R + 17);
  if (sub) { ctx.fillStyle = '#7f93ad'; ctx.font = '11px Segoe UI, Arial, sans-serif'; ctx.fillText(sub, x, y + NODE_R + 31); }
  if (tag) { ctx.fillStyle = stroke; ctx.font = '700 10px Segoe UI, Arial, sans-serif'; ctx.fillText(tag, x, y - NODE_R - 9); }
}

function lerp(a, b, u) { return a + (b - a) * u; }

function trailDot(x1, y1, x2, y2, u, r, color, blur, trailLen) {
  for (let k = 5; k >= 1; k--) {
    const uu = u - k * trailLen;
    if (uu < 0) continue;
    ctx.save(); ctx.globalAlpha = 0.14 * (6 - k) / 5;
    ctx.fillStyle = color;
    ctx.beginPath(); ctx.arc(lerp(x1, x2, uu), lerp(y1, y2, uu), r * (1 - k * 0.12), 0, Math.PI * 2); ctx.fill();
    ctx.restore();
  }
  glowCircle(lerp(x1, x2, u), lerp(y1, y2, u), r, color, blur);
}

function draw(t) {
  /* background */
  const g = ctx.createLinearGradient(0, 0, 0, H);
  g.addColorStop(0, '#0e1d33'); g.addColorStop(1, '#08121f');
  ctx.fillStyle = g; ctx.fillRect(0, 0, W, H);
  ctx.strokeStyle = 'rgba(255,255,255,0.035)'; ctx.lineWidth = 1;
  for (let x = 0; x < W; x += 40) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, H); ctx.stroke(); }
  for (let y = 0; y < H; y += 40) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke(); }

  const startA = ax + NODE_R + 4, endAx = tx - NODE_R - 4;

  /* links */
  ctx.strokeStyle = 'rgba(255,90,95,0.28)'; ctx.lineWidth = 2;
  ctx.beginPath(); ctx.moveTo(startA, cy); ctx.lineTo(endAx, cy); ctx.stroke();
  const fade = clamp((t - S.startB) / 0.6, 0, 1);
  if (fade > 0) {
    ctx.save(); ctx.setLineDash([6, 6]); ctx.strokeStyle = 'rgba(255,176,46,' + (0.5 * fade) + ')'; ctx.lineWidth = 1.6;
    others.forEach(o => { ctx.beginPath(); ctx.moveTo(tx + NODE_R + 4, cy); ctx.lineTo(ox - NODE_R - 4, o.y); ctx.stroke(); });
    ctx.restore();
  }

  /* how strongly the target is being hit right now, plus expanding rings */
  let hit = 0;
  S.dots.forEach(d => {
    const land = d.t0 + d.dur;
    if (t >= land) {
      const age = t - land;
      hit = Math.max(hit, Math.exp(-age / 0.22));
      if (age < 0.6 && (D.pattern !== 'flood' || ((Math.round(land * 100)) % 3 === 0))) {
        ctx.save(); ctx.globalAlpha = 0.45 * (1 - age / 0.6);
        ctx.strokeStyle = '#ff5a5f'; ctx.lineWidth = 2;
        ctx.beginPath(); ctx.arc(tx, cy, NODE_R + 4 + age * 70, 0, Math.PI * 2); ctx.stroke();
        ctx.restore();
      }
    }
  });

  /* spread arrivals light up the other nodes */
  const flash = others.map(() => 0);
  S.spread.forEach(s => { const arr = s.t0 + s.dur; if (t >= arr) flash[s.j] = Math.exp(-(t - arr) / 0.55); });

  /* nodes */
  drawNode(ax, cy, '#f5a524', 0.25, D.source, '', 'ATTACKER');
  drawNode(tx, cy, '#ff5a5f', hit, D.target, '', 'TARGET');
  others.forEach((o, j) => {
    const f = flash[j];
    drawNode(ox, o.y, f > 0.05 ? '#ffb02e' : '#7f93ad', f, o.ip, o.packets != null ? 'packets seen: ' + o.packets : '', '');
  });
  if (D.others.length > others.length) {
    ctx.fillStyle = '#7f93ad'; ctx.font = '11px Segoe UI, Arial, sans-serif'; ctx.textAlign = 'center';
    ctx.fillText('+' + (D.others.length - others.length) + ' more nodes', ox, H - 14);
  }
  if (!others.length) {
    ctx.fillStyle = '#7f93ad'; ctx.font = '12px Segoe UI, Arial, sans-serif'; ctx.textAlign = 'center';
    ctx.fillText('No other nodes recorded on the segment', ox, cy);
  }

  /* phase 1: observed attack traffic */
  S.dots.forEach(d => {
    if (t >= d.t0 && t <= d.t0 + d.dur) {
      const u = (t - d.t0) / d.dur;
      trailDot(startA, cy, endAx, cy + d.off, u, d.r, '#ff5a5f', 14, 0.05);
    }
  });

  /* phase 2: simulated potential spread */
  S.spread.forEach(s => {
    if (t >= s.t0 && t <= s.t0 + s.dur) {
      const o = others[s.j];
      const u = (t - s.t0) / s.dur;
      trailDot(tx + NODE_R + 4, cy, ox - NODE_R - 4, o.y, u, 5, '#ffb02e', 12, 0.05);
    }
  });

  /* text overlays */
  ctx.textAlign = 'left';
  ctx.fillStyle = '#ffffff'; ctx.font = '700 16px Segoe UI, Arial, sans-serif';
  ctx.fillText(D.label.toUpperCase(), 20, 30);
  ctx.fillStyle = '#9fb3c8'; ctx.font = '12px Segoe UI, Arial, sans-serif';
  ctx.fillText(S.caption, 20, 50);

  const inB = t >= S.startB;
  ctx.font = '600 12px Segoe UI, Arial, sans-serif';
  ctx.fillStyle = inB ? '#5d7390' : '#ff7b7f';
  ctx.fillText('\u2460 Observed attack traffic (from captured packets)', 20, H - 36);
  ctx.fillStyle = inB ? '#ffb02e' : '#5d7390';
  ctx.fillText('\u2461 Potential spread (simulated, not observed)', 20, H - 16);
}

/* ---------- animation loop with replay / pause ---------- */
let animStart = performance.now(), paused = false, pausedAt = 0;
function frame(now) {
  let t = paused ? pausedAt : ((now - animStart) / 1000) % S.total;
  draw(t);
  requestAnimationFrame(frame);
}
document.getElementById('replay').onclick = function () { animStart = performance.now(); paused = false; document.getElementById('pause').innerHTML = '&#10074;&#10074; Pause'; };
document.getElementById('pause').onclick = function () {
  const now = performance.now();
  if (!paused) { pausedAt = ((now - animStart) / 1000) % S.total; paused = true; this.innerHTML = '&#9654; Play'; }
  else { animStart = now - pausedAt * 1000; paused = false; this.innerHTML = '&#10074;&#10074; Pause'; }
};
window.addEventListener('resize', rebuild);
rebuild();
requestAnimationFrame(frame);
</script>
'''


def attack_pattern(attack_type):
    """Map an attack name to an animation style."""
    name = str(attack_type).lower()
    if "scan" in name:
        return "scan"
    if "brute" in name:
        return "brute"
    if "web" in name:
        return "web"
    if "infiltr" in name or "lateral" in name:
        return "infil"
    if "dos" in name or "flood" in name:
        return "flood"
    return "other"


def render_animation(row, path, affected):
    """Animated attacker -> target path, then simulated spread to other nodes."""
    source, target = str(row["SourceIP"]), str(row["DestinationIP"])
    others = []
    for node in affected:
        ip = node.get("ip")
        if ip and ip not in (source, target) and all(o["ip"] != ip for o in others):
            others.append({"ip": ip, "packets": node.get("packet_count")})
    data = {
        "pattern": attack_pattern(row["AttackType"]),
        "label": str(row["AttackType"]),
        "source": source,
        "target": target,
        "others": others,
    }
    components.html(ANIMATION_HTML.replace("__DATA__", json.dumps(data)), height=440)
    st.caption("Illustrative animation. Red dots: attack traffic between the attacker and the "
               "target, as observed in the captured packets. Orange dots: simulated potential "
               "spread to other nodes on the same segment (not observed).")


# ============================================================
# PAGES
# ============================================================

def render_alerts(incidents):
    attacks = incidents[is_attack(incidents)] if not incidents.empty else incidents

    if attacks.empty:
        st.markdown('<div class="calm"><b>No attacks detected.</b> Network looks normal.</div>',
                    unsafe_allow_html=True)
    else:
        latest = attacks.iloc[0]
        icon = SEVERITY_ICON.get(str(latest["Severity"]).lower(), "🔴")
        seen = pd.to_datetime(latest["LastSeen"], errors="coerce")
        age = (datetime.now() - seen.to_pydatetime()).total_seconds() if pd.notna(seen) else None
        if age is not None and age <= 60:
            status = "🔥 ACTIVE NOW"
        elif age is not None:
            status = f"last activity {int(age // 60)} min ago"
        else:
            status = ""
        st.markdown(
            f'<div class="alert">{icon} <b>ALERT: {latest["AttackType"]}</b> &nbsp; {status}<br>'
            f'{latest["SourceIP"]} → {latest["DestinationIP"]} · '
            f'severity {latest["Severity"]} · seen {int(latest["HitCount"])} time(s) · '
            f'last seen {str(latest["LastSeen"])[:19]}</div>',
            unsafe_allow_html=True,
        )
        st.caption("Open **Incident View** in the sidebar for impacted nodes, explanation and mitigation.")

    total = len(incidents)
    n_attacks = len(attacks)
    top = attacks["AttackType"].mode().iat[0] if n_attacks else "—"
    avg = confidence_pct(attacks["Confidence"].mean()) if n_attacks else "N/A"
    c1, c2, c3, c4 = st.columns(4)
    kpi(c1, "Total Incidents", total)
    kpi(c2, "Attacks", n_attacks)
    kpi(c3, "Most Common Attack", top)
    kpi(c4, "Avg Attack Confidence", avg)

    st.markdown("#### Recent alerts")
    if attacks.empty:
        st.info("Waiting for detections…")
        return
    view = attacks[["LastSeen", "AttackType", "SourceIP", "DestinationIP", "Severity", "HitCount"]].head(15).copy()
    view["LastSeen"] = view["LastSeen"].astype(str).str[:19]
    st.dataframe(view, use_container_width=True, hide_index=True)


def render_incident(incidents):
    if incidents.empty:
        st.info("No incidents yet.")
        return

    options = incidents.index.tolist()
    chosen = st.selectbox("Select incident", options,
                          format_func=lambda i: incident_label(incidents.loc[i]))
    row = incidents.loc[chosen]
    incident_id = int(row["IncidentID"])

    a, b, c, d = st.columns(4)
    kpi(a, "Attack", row["AttackType"])
    kpi(b, "Confidence", confidence_pct(row["Confidence"]))
    kpi(c, "Severity", row["Severity"])
    kpi(d, "Last seen", str(row["LastSeen"])[:19])
    if pd.notna(row["Description"]):
        st.caption(str(row["Description"]))

    tab_impact, tab_xai, tab_fix = st.tabs(
        ["💥 Impacted nodes (Digital Twin)", "🔍 Why flagged (SHAP)", "🛠️ Mitigation"]
    )

    # ---------------- Digital twin ----------------
    with tab_impact:
        twin, error = load_twin(incident_id)
        if error:
            st.warning(f"Could not read Digital Twin results: {error}")
        elif twin.empty:
            st.info("No Digital Twin simulation stored for this incident yet.")
        else:
            result = twin.iloc[0]
            affected = parse_json(result["AffectedNodes"], [])
            path = parse_json(result["ImpactPath"], [])
            st.metric("Nodes in the simulation", len(affected))
            def static_graph():
                st.graphviz_chart(
                    topology_dot(row["SourceIP"], row["DestinationIP"], path, affected),
                    use_container_width=False,
                )

            view = st.radio("View", ["Animated attack path", "Static graph"],
                            horizontal=True, key="impact_view")
            if view.startswith("Animated"):
                try:
                    render_animation(row, path, affected)
                except Exception as error:  # never break the page
                    st.warning(f"Animation unavailable ({error}); showing the static graph.")
                    static_graph()
            else:
                static_graph()
            if affected:
                st.markdown("**Nodes at risk**")
                rows = []
                for node in affected:
                    ip = node["ip"]
                    role = ("Attacker" if ip == row["SourceIP"]
                            else "Target" if ip == row["DestinationIP"]
                            else "Other node on segment")
                    rows.append({"Node": ip, "Role": role,
                                 "Connections": node.get("connectivity"),
                                 "Packets seen": node.get("packet_count")})
                rows.sort(key=lambda r: {"Target": 0, "Attacker": 1}.get(r["Role"], 2))
                st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
            else:
                st.info("No nodes were recorded for this simulation.")
            st.caption("Digital Twin built from the packets observed on the network: "
                       "the attacker, the target, and the other nodes seen on the same segment.")

    # ---------------- SHAP ----------------
    with tab_xai:
        shap_df, error = load_shap(incident_id)
        if error:
            st.warning(f"Could not read SHAP data: {error}")
        elif shap_df.empty:
            st.info("No SHAP explanation was stored for this incident "
                    "(behavioural detections have no SHAP values).")
        else:
            payload = parse_json(shap_df.iloc[0]["ShapExplanation"], {})
            contributions = payload.get("contributions", [])
            if not contributions:
                st.info("The stored explanation is empty.")
            else:
                frame = pd.DataFrame(contributions)
                frame["abs"] = frame["shap_value"].abs()
                top = frame.sort_values("abs", ascending=False).head(10)
                st.markdown(f"**Model prediction:** {payload.get('prediction', row['AttackType'])}")
                st.bar_chart(top.set_index("feature")["shap_value"])
                pushing = top[top["shap_value"] > 0]["feature"].head(3).tolist()
                if pushing:
                    st.write("Strongest evidence for this attack: " + ", ".join(f"`{f}`" for f in pushing))
                st.caption("Positive values push the model toward this attack class; negative values push away.")

        memory, _ = load_memory(str(row["AttackType"]))
        if not memory.empty:
            st.markdown("**Collective memory – known pattern**")
            st.write(memory.iloc[0]["PatternDescription"])
            st.caption(f"Seen {memory.iloc[0]['OccurrenceCount']} time(s) before.")

    # ---------------- Mitigation ----------------
    with tab_fix:
        fixes, error = load_mitigation(incident_id)
        if error:
            st.warning(f"Could not read mitigations: {error}. "
                       "Run db/schema.sql to create the Mitigations table.")
        elif fixes.empty:
            st.info("No mitigation recommendations stored for this incident yet.")
        else:
            for _, fix in fixes.iterrows():
                st.markdown(f"**{fix['Priority']}. {fix['Action']}**  \n"
                            f"{fix['Detail']}  \n"
                            f"Target: `{fix['Target']}` · Status: {fix['Status']}")
                st.divider()


def render_history(incidents):
    if incidents.empty:
        st.info("No incidents yet.")
        return
    search = st.text_input("Search attack type or IP")
    data = incidents
    if search:
        mask = data.astype(str).apply(lambda col: col.str.contains(search, case=False, na=False)).any(axis=1)
        data = data[mask]
    left, right = st.columns([1, 2])
    with left:
        st.markdown("#### Attack distribution")
        st.bar_chart(data["AttackType"].astype(str).value_counts())
    with right:
        st.markdown("#### Incidents")
        st.dataframe(data, use_container_width=True, hide_index=True)
    st.caption(f"{len(data)} incident(s)")


# ============================================================
# LAYOUT
# ============================================================

with st.sidebar:
    st.markdown("### 🛡️ IR-NwIDF")
    st.caption("Live network defense")
    page = st.radio("Navigation", ["Live Alerts", "Incident View", "History"])
    auto = st.toggle(f"Auto-refresh ({REFRESH_SECONDS}s)", value=True)
    if st.button("↻ Refresh now", use_container_width=True):
        st.cache_data.clear()
        st.rerun()

st.title("IR-NwIDF Security Dashboard")


def body():
    incidents, db_error = load_incidents()
    if db_error:
        st.error("Database connection or query failed.")
        with st.expander("Details"):
            st.code(db_error)
        st.warning("Check that SQL Server is running and that db/schema.sql has been applied.")
        return
    if page == "Live Alerts":
        render_alerts(incidents)
    elif page == "Incident View":
        render_incident(incidents)
    else:
        render_history(incidents)


# Only the live page needs polling; fragments refresh without losing widget state.
if auto and page == "Live Alerts" and hasattr(st, "fragment"):
    st.fragment(run_every=REFRESH_SECONDS)(body)()
else:
    body()