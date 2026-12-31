import { useEffect, useRef, useState } from "react";
import type {
  Aircraft,
  AlertEvent,
  Metrics,
  RuleInfo,
  StatsEvent,
  StatusEvent,
  StreamMessage,
} from "./types";

export interface DashboardState {
  connected: boolean;
  source: string;
  state: string;
  synthetic: boolean;
  speed: number;
  simTs: number;
  aircraft: Map<string, Aircraft>;
  alerts: AlertEvent[];
  stats: StatsEvent | null;
  status: StatusEvent | null;
  rules: RuleInfo[];
  attacks: string[];
  metrics: Metrics | null;
  selectedIcao: string | null;
  tilesOk: boolean;
  receiver: { lat: number; lon: number } | null;
}

const MAX_ALERTS = 200;

function wsUrl(): string {
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${location.host}/ws/stream`;
}

export function useDashboard(): DashboardState & {
  select: (icao: string | null) => void;
  setTilesOk: (ok: boolean) => void;
  refreshMetrics: () => void;
} {
  const [state, setState] = useState<DashboardState>({
    connected: false,
    source: "sim",
    state: "idle",
    synthetic: true,
    speed: 1,
    simTs: 0,
    aircraft: new Map(),
    alerts: [],
    stats: null,
    status: null,
    rules: [],
    attacks: [],
    metrics: null,
    selectedIcao: null,
    tilesOk: true,
    receiver: null,
  });
  const aircraftRef = useRef(state.aircraft);
  aircraftRef.current = state.aircraft;

  useEffect(() => {
    let ws: WebSocket | null = null;
    let closed = false;
    let metricsTimer: number | undefined;

    const apply = (msg: StreamMessage) => {
      setState((prev) => {
        switch (msg.type) {
          case "snapshot":
            return {
              ...prev,
              source: msg.source,
              state: msg.state,
              synthetic: msg.synthetic,
              speed: msg.speed,
              simTs: msg.sim_ts,
              receiver: msg.receiver ?? prev.receiver,
              aircraft: new Map(msg.aircraft.map((a) => [a.icao, a])),
              alerts: msg.alerts.slice(-MAX_ALERTS),
              connected: true,
            };
          case "reset":
            return {
              ...prev,
              aircraft: new Map(),
              alerts: [],
              source: msg.source,
              state: "running",
            };
          case "aircraft": {
            const next = new Map(prev.aircraft);
            for (const a of msg.aircraft) next.set(a.icao, a);
            return { ...prev, aircraft: next };
          }
          case "alert":
            return {
              ...prev,
              alerts: [...prev.alerts, msg].slice(-MAX_ALERTS),
            };
          case "stats":
            return {
              ...prev,
              stats: msg,
              source: msg.source,
              state: msg.state,
              synthetic: msg.synthetic,
              speed: msg.speed,
              simTs: msg.sim_ts,
            };
          case "status":
            return { ...prev, status: msg, state: msg.state };
          case "attack":
            return prev;
        }
      });
    };

    const connect = () => {
      ws = new WebSocket(wsUrl());
      ws.onopen = () => setState((p) => ({ ...p, connected: true }));
      ws.onmessage = (ev) => {
        try {
          apply(JSON.parse(ev.data) as StreamMessage);
        } catch {
          /* ignore malformed frames */
        }
      };
      ws.onclose = () => {
        if (!closed) setState((p) => ({ ...p, connected: false }));
        if (!closed) setTimeout(connect, 1500);
      };
      ws.onerror = () => ws?.close();
    };
    connect();

    const loadStatic = async <T,>(path: string): Promise<T | null> => {
      try {
        const res = await fetch(path);
        if (!res.ok) return null;
        return (await res.json()) as T;
      } catch {
        return null;
      }
    };
    void loadStatic<RuleInfo[]>("/api/rules").then((rules) =>
      rules && setState((p) => ({ ...p, rules })),
    );
    void loadStatic<string[]>("/api/attacks").then((attacks) =>
      attacks && setState((p) => ({ ...p, attacks })),
    );
    const pollMetrics = () =>
      void loadStatic<Metrics>("/api/metrics").then(
        (m) => m && setState((p) => ({ ...p, metrics: m })),
      );
    pollMetrics();
    metricsTimer = window.setInterval(pollMetrics, 2000);

    return () => {
      closed = true;
      ws?.close();
      if (metricsTimer) window.clearInterval(metricsTimer);
    };
  }, []);

  const select = (icao: string | null) =>
    setState((p) => ({ ...p, selectedIcao: icao }));
  const setTilesOk = (ok: boolean) => setState((p) => ({ ...p, tilesOk: ok }));
  const refreshMetrics = () =>
    void fetch("/api/metrics")
      .then((r) => r.json())
      .then((m: Metrics) => setState((p) => ({ ...p, metrics: m })))
      .catch(() => undefined);

  return { ...state, select, setTilesOk, refreshMetrics };
}
