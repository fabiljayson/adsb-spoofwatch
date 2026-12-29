export interface TrailPoint {
  lat: number;
  lon: number;
  ts: number;
}

export interface Aircraft {
  type: "aircraft";
  icao: string;
  callsign: string | null;
  lat: number | null;
  lon: number | null;
  alt_ft: number | null;
  gs_kt: number | null;
  track_deg: number | null;
  last_seen: number;
  score: number;
  rules: string[];
  attack: string | null;
  trail: TrailPoint[];
}

export interface AlertEvent {
  type: "alert";
  ts: number;
  icao: string;
  rule: string;
  severity: "low" | "medium" | "high";
  score: number;
  reason: string;
  synthetic: boolean;
}

export interface StatsEvent {
  type: "stats";
  source: string;
  state: string;
  sim_ts: number;
  speed: number;
  frames: number;
  msg_per_s: number;
  aircraft: number;
  alerts: number;
  synthetic: boolean;
}

export interface StatusEvent {
  type: "status";
  state: string;
  source: string;
  detail: string;
}

export interface AttackEvent {
  type: "attack";
  attack: string;
  icao: string;
  t_start: number;
  t_end: number;
}

export interface ResetEvent {
  type: "reset";
  source: string;
}

export interface SnapshotMessage {
  type: "snapshot";
  source: string;
  state: string;
  synthetic: boolean;
  speed: number;
  sim_ts: number;
  receiver: { lat: number; lon: number } | null;
  aircraft: Aircraft[];
  alerts: AlertEvent[];
}

export type StreamMessage =
  | SnapshotMessage
  | { type: "aircraft"; aircraft: Aircraft[] }
  | AlertEvent
  | StatsEvent
  | StatusEvent
  | AttackEvent
  | ResetEvent;

export interface RuleInfo {
  name: string;
  enabled: boolean;
  version: string;
  params: Record<string, unknown>;
  description: string;
}

export interface Metrics {
  synthetic: boolean;
  source?: string;
  available?: boolean;
  state?: string;
  frames?: number;
  aircraft?: number;
  alerts?: number;
  labels_total?: number;
  labels_evaluated?: number;
  labels_detected?: number;
  labels_pending?: number;
  recall?: number | null;
  precision?: number | null;
  clean_aircraft?: number;
  clean_aircraft_flagged?: number;
}
