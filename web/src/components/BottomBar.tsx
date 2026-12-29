import type { DashboardState } from "../useDashboard";

export default function BottomBar({ dash }: { dash: DashboardState }) {
  const m = dash.metrics;
  const simTime = dash.simTs;
  const hh = Math.floor(simTime / 3600);
  const mm = Math.floor((simTime % 3600) / 60);
  const ss = Math.floor(simTime % 60);
  const clock = `${String(hh).padStart(2, "0")}:${String(mm).padStart(2, "0")}:${String(ss).padStart(2, "0")}`;

  return (
    <footer className="bottom-bar" role="contentinfo">
      <span className="bb-item">
        Source: <strong>{dash.source}</strong>
        {dash.synthetic && <em className="synthetic-tag">synthetic data</em>}
      </span>
      <span className="bb-item">
        State: <strong>{dash.state}</strong>
        {!dash.connected && <em className="warn-tag">offline</em>}
      </span>
      <span className="bb-item">
        Rate: <strong>{dash.stats ? `${dash.stats.msg_per_s.toFixed(0)} msg/s` : "—"}</strong>
      </span>
      <span className="bb-item">
        Aircraft: <strong>{dash.aircraft.size}</strong>
      </span>
      <span className="bb-item">
        Alerts: <strong>{dash.alerts.length}</strong>
      </span>
      {dash.source !== "live" && (
        <span className="bb-item">
          Sim time: <strong>{clock}</strong>
          {dash.speed !== 1 && <span className="dim"> @{dash.speed}×</span>}
        </span>
      )}
      {dash.synthetic && m?.available && (
        <span className="bb-item metrics">
          {m.labels_evaluated != null && m.labels_evaluated > 0 ? (
            <>
              Recall <strong>{((m.recall ?? 0) * 100).toFixed(0)}%</strong>
              {" · "}Precision <strong>{m.precision != null ? `${(m.precision * 100).toFixed(0)}%` : "—"}</strong>
              {" · "}Clean flagged <strong>{m.clean_aircraft_flagged ?? 0}/{m.clean_aircraft ?? 0}</strong>
              <span className="dim"> (synthetic)</span>
            </>
          ) : (
            <span className="dim">inject an attack to measure detection</span>
          )}
        </span>
      )}
      {!dash.tilesOk && <span className="bb-item warn-tag">offline map (no tiles)</span>}
    </footer>
  );
}
