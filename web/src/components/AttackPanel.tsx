import { useState } from "react";
import type { DashboardState } from "../useDashboard";

interface Props {
  dash: DashboardState;
  refreshMetrics: () => void;
}

export default function AttackPanel({ dash, refreshMetrics }: Props) {
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState("");
  const isSim = dash.source === "sim";

  const inject = async (type: string) => {
    setBusy(type);
    setMessage("");
    try {
      const res = await fetch("/api/sim/inject", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ type }),
      });
      const data = (await res.json()) as {
        ok?: boolean;
        attack?: string;
        icao?: string;
        detail?: string;
      };
      if (!res.ok) {
        setMessage(data.detail ?? `Injection failed (${res.status})`);
      } else {
        setMessage(`Injected ${data.attack ?? type} on ${data.icao ?? "target"}`);
        refreshMetrics();
      }
    } catch {
      setMessage("Injection request failed");
    } finally {
      setBusy(null);
    }
  };

  return (
    <section className="panel attack-panel" aria-label="Attack injection">
      <h2 className="panel-title">Inject attack {isSim && <span className="synthetic-tag">synthetic</span>}</h2>
      {!isSim ? (
        <p className="empty">Attack injection is only available for the simulator source.</p>
      ) : (
        <>
          <div className="attack-buttons" role="group" aria-label="Attack types">
            {dash.attacks.map((t) => (
              <button
                key={t}
                type="button"
                className="attack-btn"
                disabled={busy !== null || dash.state === "ended"}
                onClick={() => void inject(t)}
                aria-label={`Inject ${t} attack`}
              >
                {busy === t ? "…" : t.replace(/_/g, " ")}
              </button>
            ))}
          </div>
          {message && (
            <p className="attack-message" role="status">
              {message}
            </p>
          )}
        </>
      )}
    </section>
  );
}
