import { useEffect, useRef } from "react";
import {
  CircleMarker,
  DivIcon,
  LeafletMap,
  Marker,
  Polyline,
  TileLayer,
  type Layer,
  type Map as LeafletMapInstance,
} from "leaflet";
import "leaflet/styles.css";
import type { Aircraft } from "../types";
import type { DashboardState } from "../useDashboard";

export type StatusKind = "clean" | "suspect" | "confirmed" | "ghost";

export function statusOf(a: Aircraft): StatusKind {
  if (a.attack === "GHOST_SPAWN") return "ghost";
  if (a.score >= 50 || a.rules.length >= 2) return "confirmed";
  if (a.score > 0 || a.rules.length > 0 || a.attack) return "suspect";
  return "clean";
}

export const STATUS_COLOR: Record<StatusKind, string> = {
  clean: "#64748b",
  suspect: "#d97706",
  confirmed: "#dc2626",
  ghost: "#0ea5e9",
};

export const STATUS_LABEL: Record<StatusKind, string> = {
  clean: "Clean",
  suspect: "Suspected",
  confirmed: "Confirmed spoofed",
  ghost: "Ghost (synthetic)",
};

// ── div icons ──────────────────────────────────────────────────

const SIZE = 30;

function planeSvg(color: string): string {
  return `<svg width="${SIZE}" height="${SIZE}" viewBox="0 0 30 30" xmlns="http://www.w3.org/2000/svg">
    <path d="M15 3 L24 24 L17.5 20.5 L15 25 L12.5 20.5 L6 24 Z"
      fill="${color}" stroke="#ffffff" stroke-width="1.4" stroke-linejoin="round"/>
  </svg>`;
}

function ghostSvg(color: string): string {
  return `<svg width="${SIZE}" height="${SIZE}" viewBox="0 0 30 30" xmlns="http://www.w3.org/2000/svg">
    <path d="M15 2 L27 15 L15 28 L3 15 Z" fill="none"
      stroke="${color}" stroke-width="2.4" stroke-dasharray="5 3" stroke-linejoin="round"/>
    <circle cx="15" cy="15" r="2.6" fill="${color}"/>
  </svg>`;
}

function warnSvg(color: string): string {
  return `<svg width="${SIZE}" height="${SIZE}" viewBox="0 0 30 30" xmlns="http://www.w3.org/2000/svg">
    <path d="M15 3 L27 25 L3 25 Z" fill="${color}" stroke="#ffffff" stroke-width="1.2" stroke-linejoin="round"/>
    <text x="15" y="22" text-anchor="middle" font-size="14" font-weight="700"
      fill="#ffffff" font-family="system-ui, sans-serif">!</text>
  </svg>`;
}

function iconFor(kind: StatusKind, trackDeg: number | null, selected: boolean): DivIcon {
  const svg =
    kind === "ghost" ? ghostSvg(STATUS_COLOR.ghost) : kind === "clean" ? planeSvg(STATUS_COLOR.clean) : warnSvg(STATUS_COLOR[kind]);
  const rot = trackDeg ?? 0;
  const cls = `sw-icon${selected ? " sw-selected" : ""}${kind === "ghost" ? " sw-ghost" : ""}`;
  return new DivIcon({
    className: cls,
    html: `<div class="sw-icon-inner" style="transform: rotate(${rot}deg)">${svg}</div>`,
    iconSize: [SIZE, SIZE],
    iconAnchor: [SIZE / 2, SIZE / 2],
  });
}

// ── component ──────────────────────────────────────────────────

interface Props {
  dash: DashboardState;
  onSelect: (icao: string | null) => void;
  setTilesOk: (ok: boolean) => void;
  receiver: { lat: number; lon: number } | null;
}

interface AcLayers {
  marker: Marker;
  trail: Polyline | null;
  lastSig: string;
}

export default function MapView({ dash, onSelect, setTilesOk, receiver }: Props) {
  const containerRef = useRef<HTMLDivElement>(null);
  const mapRef = useRef<LeafletMapInstance | null>(null);
  const layersRef = useRef<Map<string, AcLayers>>(new Map());
  const tileLayerRef = useRef<TileLayer | null>(null);
  const tilesOkRef = useRef(true);
  const tileErrors = useRef(0);
  const receiverLayerRef = useRef<Layer[]>([]);
  const onSelectRef = useRef(onSelect);
  onSelectRef.current = onSelect;
  const setTilesOkRef = useRef(setTilesOk);
  setTilesOkRef.current = setTilesOk;
  const dashRef = useRef(dash);
  dashRef.current = dash;

  useEffect(() => {
    if (!containerRef.current || mapRef.current) return;
    const offline = typeof navigator !== "undefined" && !navigator.onLine;

    const map = new LeafletMap(containerRef.current, {
      center: receiver ? [receiver.lat, receiver.lon] : [11.55, 3.72],
      zoom: receiver ? 7 : 6,
      zoomControl: true,
      attributionControl: true,
    });
    mapRef.current = map;

    const addTiles = () => {
      if (tileLayerRef.current || !tilesOkRef.current) return;
      const tl = new TileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
        maxZoom: 19,
        attribution:
          '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors',
      });
      tl.on("tileerror", () => {
        if (!tilesOkRef.current) return;
        tileErrors.current += 1;
        if (tileErrors.current >= 3) {
          tilesOkRef.current = false;
          tileErrors.current = 0;
          tl.remove();
          tileLayerRef.current = null;
          setTilesOkRef.current(false);
        }
      });
      tl.addTo(map);
      tileLayerRef.current = tl;
    };

    tilesOkRef.current = !offline;
    setTilesOkRef.current(!offline);
    if (!offline) addTiles();

    const onOnline = () => {
      if (tilesOkRef.current) return;
      tilesOkRef.current = true;
      tileErrors.current = 0;
      setTilesOkRef.current(true);
      addTiles();
    };
    window.addEventListener("online", onOnline);

    return () => {
      window.removeEventListener("online", onOnline);
      map.remove();
      mapRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // receiver may arrive after mount (snapshot)
  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;
    for (const l of receiverLayerRef.current) l.remove();
    receiverLayerRef.current = [];
    if (receiver) {
      const dot = new CircleMarker([receiver.lat, receiver.lon], {
        radius: 7,
        color: "#075985",
        weight: 2,
        fillColor: "#0ea5e9",
        fillOpacity: 0.9,
      });
      dot.bindTooltip("RECEIVER", {
        permanent: true,
        direction: "top",
        offset: [0, -8],
        className: "sw-receiver-label",
      });
      dot.addTo(map);
      receiverLayerRef.current.push(dot);
      if (!dashRef.current.aircraft.size) {
        map.setView([receiver.lat, receiver.lon], 7);
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [receiver?.lat, receiver?.lon]);

  // ── push aircraft/trail updates ──────────────────────────────
  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;

    const seen = new Set<string>();
    for (const a of dash.aircraft.values()) {
      if (a.lat == null || a.lon == null) continue;
      seen.add(a.icao);
      const kind = statusOf(a);
      const selected = dash.selectedIcao === a.icao;
      const sig = `${kind}|${a.track_deg ?? ""}|${selected}|${a.score}`;
      const pos: [number, number] = [a.lat, a.lon];
      const trailPts: [number, number][] = a.trail
        .filter((p) => p.lat != null && p.lon != null)
        .map((p) => [p.lat, p.lon]);

      let entry = layersRef.current.get(a.icao);
      if (!entry) {
        const marker = new Marker(pos, {
          icon: iconFor(kind, a.track_deg, selected),
          keyboard: true,
          title: `${a.callsign ?? a.icao} — ${STATUS_LABEL[kind]}`,
        });
        marker.on("click", () => onSelectRef.current(a.icao));
        marker.addTo(map);
        entry = { marker, trail: null, lastSig: "" };
        layersRef.current.set(a.icao, entry);
      } else {
        entry.marker.setLatLng(pos);
      }

      if (entry.lastSig !== sig) {
        entry.marker.setIcon(iconFor(kind, a.track_deg, selected));
        entry.lastSig = sig;
      }

      // trail
      if (trailPts.length > 1) {
        if (!entry.trail) {
          entry.trail = new Polyline(trailPts, {
            color: STATUS_COLOR[kind],
            weight: 1.5,
            opacity: 0.55,
          });
          entry.trail.addTo(map);
        } else {
          entry.trail.setLatLngs(trailPts);
          entry.trail.setStyle({ color: STATUS_COLOR[kind] });
        }
      } else if (entry.trail) {
        entry.trail.remove();
        entry.trail = null;
      }
    }

    // drop vanished aircraft
    for (const [icao, entry] of layersRef.current) {
      if (!seen.has(icao)) {
        entry.marker.remove();
        entry.trail?.remove();
        layersRef.current.delete(icao);
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dash.aircraft, dash.selectedIcao]);

  // ── focus selected aircraft ──────────────────────────────────
  useEffect(() => {
    const map = mapRef.current;
    if (!map || !dash.selectedIcao) return;
    const a = dash.aircraft.get(dash.selectedIcao);
    if (a?.lat != null && a?.lon != null) {
      map.flyTo([a.lat, a.lon], Math.max(map.getZoom(), 9), { duration: 0.8 });
    }
  }, [dash.selectedIcao, dash.aircraft]);

  return (
    <div
      ref={containerRef}
      className={`map-container${dash.tilesOk ? "" : " tiles-off"}`}
      role="application"
      aria-label="Aircraft position map"
    />
  );
}
