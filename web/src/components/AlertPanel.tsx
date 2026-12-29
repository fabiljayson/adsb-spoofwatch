import type { Aircraft, AlertEvent } from "../types";
import { STATUS_COLOR, STATUS_LABEL, statusOf } from "./MapView";
import type { DashboardState } from "../useDashboard";

interface Props {
  dash: DashboardState;
  onSelect: (icao: string | null) => void;
}

function severityBadge(sev: AlertEvent["severity"]): string {
  return sev === "high" ? "sev-high" : sev === "medium" ? "sev-med" : "sev-low";
}

export default function AlertPanel({ dash, onSelect }: Props) {
  const selected = dash.selectedIcao ? dash.aircraft.get(dash.selectedIcao) : undefined;
  const alerts = [...dash.alerts].reverse();

  return (
    <aside className="panel alerts-panel" aria-label="Alerts and aircraft detail">
      {selected && <AircraftDetail a={selected} />}
      <h2 className="panel-title">
        Live alerts <span className="count">{dash.alerts.length}</span>
      </h2>
      <ul className="alert-list" aria-live="polite">
        {alerts.length === 0 && <li className="empty">No alerts yet.</li>}
        {alerts.map((al, i) => (
          <li key={`${al.ts}-${al.icao}-${al.rule}-${i}`}>
            <button
              type="button"
              className={`alert-item sev-${al.severity} ${
                dash.selectedIcao === al.icao ? "selected" : ""
              }`}
              onClick={() => onSelect(al.icao)}
              aria-label={`${al.rule} for ${al.icao}: ${al.reason}`}
            >
              <span className={`sev-dot ${severityBadge(al.severity)}`} aria-hidden="true" />
              <span className="alert-main">
                <strong>{al.rule}</strong>
                <span className="alert-icao">{al.icao}</span>
              </span>
              <span className="alert-score">{al.score}</span>
              <span className="alert-reason">{al.reason}</span>
            </button>
          </li>
        ))}
      </ul>
    </aside>
  );
}

function AircraftDetail({ a }: { a: Aircraft }) {
  const kind = statusOf(a);
  const color = STATUS_COLOR[kind];
  return (
    <section className="aircraft-detail" aria-label={`Aircraft ${a.icao} details`}>
      <h3>
        <span
          className="status-swatch"
          style={{ background: color }}
          aria-hidden="true"
        />
        {a.callsign ?? a.icao}
        <span className="icao">{a.icao}</span>
      </h3>
      <p className="status-line" style={{ color }}>
        {STATUS_LABEL[kind]}
        {a.attack ? ` — attack: ${a.attack}` : ""}
      </p>
      <dl className="detail-grid">
        <dt>Lat / Lon</dt>
        <dd>
          {a.lat?.toFixed(4) ?? "—"}, {a.lon?.toFixed(4) ?? "—"}
        </dd>
        <dt>Altitude</dt>
        <dd>{a.alt_ft != null ? `${a.alt_ft.toLocaleString()} ft` : "—"}</dd>
        <dt>Speed</dt>
        <dd>{a.gs_kt != null ? `${Math.round(a.gs_kt)} kt` : "—"}</dd>
        <dt>Heading</dt>
        <dd>{a.track_deg != null ? `${Math.round(a.track_deg)}°` : "—"}</dd>
        <dt>Score</dt>
        <dd>{a.score}/100</dd>
        <dt>Rules fired</dt>
        <dd>{a.rules.length ? a.rules.join(", ") : "none"}</dd>
      </dl>
    </section>
  );
}
