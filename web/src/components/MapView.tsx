import { useEffect, useRef } from "react";
import maplibregl from "maplibre-gl";
import "maplibre-gl/dist/maplibre-gl.css";
import type { Aircraft } from "../types";
import type { DashboardState } from "../useDashboard";

const OSM_STYLE: maplibregl.StyleSpecification = {
  version: 8,
  sources: {
    osm: {
      type: "raster",
      tiles: ["https://tile.openstreetmap.org/{z}/{x}/{y}.png"],
      tileSize: 256,
      attribution:
        '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors',
      maxzoom: 19,
    },
  },
  layers: [{ id: "osm", type: "raster", source: "osm" }],
};

const DARK_STYLE: maplibregl.StyleSpecification = {
  version: 8,
  sources: {},
  layers: [{ id: "bg", type: "background", paint: { "background-color": "#0b1220" } }],
};

export type StatusKind = "clean" | "suspect" | "confirmed" | "ghost";

export function statusOf(a: Aircraft): StatusKind {
  if (a.attack === "GHOST_SPAWN") return "ghost";
  if (a.score >= 50 || a.rules.length >= 2) return "confirmed";
  if (a.score > 0 || a.rules.length > 0 || a.attack) return "suspect";
  return "clean";
}

export const STATUS_COLOR: Record<StatusKind, string> = {
  clean: "#7d8aa5",
  suspect: "#f59e0b",
  confirmed: "#ef4444",
  ghost: "#22d3ee",
};

export const STATUS_LABEL: Record<StatusKind, string> = {
  clean: "Clean",
  suspect: "Suspected",
  confirmed: "Confirmed spoofed",
  ghost: "Ghost (synthetic)",
};

// ── icon drawing ───────────────────────────────────────────────

function makeIcon(
  map: maplibregl.Map,
  name: string,
  draw: (ctx: CanvasRenderingContext2D, s: number) => void,
): void {
  if (map.hasImage(name)) return;
  const size = 28;
  const canvas = document.createElement("canvas");
  canvas.width = size * 2;
  canvas.height = size * 2;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  ctx.scale(2, 2);
  draw(ctx, size);
  map.addImage(name, ctx.getImageData(0, 0, canvas.width, canvas.height), {
    pixelRatio: 2,
  });
}

function drawPlane(ctx: CanvasRenderingContext2D, s: number, color: string): void {
  ctx.beginPath();
  ctx.moveTo(s / 2, 3);
  ctx.lineTo(s - 5, s - 4);
  ctx.lineTo(s / 2 + 4, s - 7);
  ctx.lineTo(s / 2, s - 4);
  ctx.lineTo(5, s - 4);
  ctx.closePath();
  ctx.fillStyle = color;
  ctx.fill();
  ctx.lineWidth = 1.4;
  ctx.strokeStyle = "rgba(10,15,30,0.9)";
  ctx.stroke();
}

function drawGhost(ctx: CanvasRenderingContext2D, s: number, color: string): void {
  ctx.beginPath();
  ctx.moveTo(s / 2, 2);
  ctx.lineTo(s - 3, s / 2);
  ctx.lineTo(s / 2, s - 2);
  ctx.lineTo(3, s / 2);
  ctx.closePath();
  ctx.setLineDash([4, 3]);
  ctx.lineWidth = 2;
  ctx.strokeStyle = color;
  ctx.stroke();
  ctx.setLineDash([]);
  ctx.beginPath();
  ctx.arc(s / 2, s / 2, 2.5, 0, Math.PI * 2);
  ctx.fillStyle = color;
  ctx.fill();
}

function drawWarn(ctx: CanvasRenderingContext2D, s: number, color: string): void {
  ctx.beginPath();
  ctx.moveTo(s / 2, 2);
  ctx.lineTo(s - 3, s - 3);
  ctx.lineTo(3, s - 3);
  ctx.closePath();
  ctx.fillStyle = color;
  ctx.fill();
  ctx.lineWidth = 1.2;
  ctx.strokeStyle = "rgba(10,15,30,0.9)";
  ctx.stroke();
  ctx.fillStyle = "#0b1220";
  ctx.font = `bold ${Math.round(s / 3)}px sans-serif`;
  ctx.textAlign = "center";
  ctx.fillText("!", s / 2, s - 6);
}

const ICON_KINDS: StatusKind[] = ["clean", "suspect", "confirmed", "ghost"];

function addDataLayers(
  map: maplibregl.Map,
  receiver: { lat: number; lon: number } | null,
  onSelect: (icao: string | null) => void,
): void {
  for (const kind of ICON_KINDS) {
    const color = STATUS_COLOR[kind];
    makeIcon(map, `ac-${kind}`, (ctx, s) => {
      if (kind === "ghost") drawGhost(ctx, s, color);
      else if (kind !== "clean") drawWarn(ctx, s, color);
      else drawPlane(ctx, s, color);
    });
  }

  const empty = { type: "FeatureCollection" as const, features: [] };
  if (!map.getSource("aircraft")) {
    map.addSource("aircraft", { type: "geojson", data: empty });
    map.addSource("trails", { type: "geojson", data: empty });
    map.addSource("receiver", {
      type: "geojson",
      data: {
        type: "FeatureCollection",
        features: receiver
          ? [
              {
                type: "Feature",
                properties: {},
                geometry: { type: "Point", coordinates: [receiver.lon, receiver.lat] },
              },
            ]
          : [],
      },
    });
  }

  if (!map.getLayer("trails")) {
    map.addLayer({
      id: "trails",
      type: "line",
      source: "trails",
      paint: { "line-color": ["get", "color"], "line-width": 1.5, "line-opacity": 0.55 },
    });
  }
  if (!map.getLayer("receiver-dot")) {
    map.addLayer({
      id: "receiver-dot",
      type: "circle",
      source: "receiver",
      paint: {
        "circle-radius": 7,
        "circle-color": "#38bdf8",
        "circle-stroke-color": "#0b1220",
        "circle-stroke-width": 2,
      },
    });
    map.addLayer({
      id: "receiver-label",
      type: "symbol",
      source: "receiver",
      layout: {
        "text-field": "RECEIVER",
        "text-size": 10,
        "text-offset": [0, 1.4],
        "text-anchor": "top",
      },
      paint: {
        "text-color": "#7dd3fc",
        "text-halo-color": "#0b1220",
        "text-halo-width": 1.5,
      },
    });
  }
  if (!map.getLayer("aircraft")) {
    map.addLayer({
      id: "aircraft",
      type: "symbol",
      source: "aircraft",
      layout: {
        "icon-image": ["get", "icon"],
        "icon-size": 0.9,
        "icon-rotate": ["coalesce", ["get", "track"], 0],
        "icon-rotation-alignment": "map",
        "icon-allow-overlap": true,
        "text-field": ["case", ["==", ["get", "flagged"], true], ["get", "label"], ""],
        "text-size": 10,
        "text-offset": [0, 1.6],
        "text-anchor": "top",
        "text-optional": true,
      },
      paint: {
        "text-color": "#e2e8f0",
        "text-halo-color": "#0b1220",
        "text-halo-width": 1.6,
      },
    });
    map.on("click", "aircraft", (e) => {
      const icao = e.features?.[0]?.properties?.icao as string | undefined;
      onSelect(icao ?? null);
    });
    map.on("mouseenter", "aircraft", () => {
      map.getCanvas().style.cursor = "pointer";
    });
    map.on("mouseleave", "aircraft", () => {
      map.getCanvas().style.cursor = "";
    });
  }
}

interface Props {
  dash: DashboardState;
  onSelect: (icao: string | null) => void;
  setTilesOk: (ok: boolean) => void;
  receiver: { lat: number; lon: number } | null;
}

export default function MapView({ dash, onSelect, setTilesOk, receiver }: Props) {
  const containerRef = useRef<HTMLDivElement>(null);
  const mapRef = useRef<maplibregl.Map | null>(null);
  const aircraftRef = useRef<Map<string, Aircraft>>(new Map());
  const onSelectRef = useRef(onSelect);
  onSelectRef.current = onSelect;
  const setTilesOkRef = useRef(setTilesOk);
  setTilesOkRef.current = setTilesOk;
  const receiverRef = useRef(receiver);
  receiverRef.current = receiver;
  const tileErrors = useRef(0);
  const darkMode = useRef(false);

  useEffect(() => {
    if (!containerRef.current || mapRef.current) return;
    const offline = typeof navigator !== "undefined" && !navigator.onLine;
    const initialStyle = offline ? DARK_STYLE : OSM_STYLE;
    const map = new maplibregl.Map({
      container: containerRef.current,
      style: initialStyle,
      center: receiverRef.current ? [receiverRef.current.lon, receiverRef.current.lat] : [11.55, 3.72],
      zoom: receiverRef.current ? 7 : 6,
      attributionControl: { compact: true },
    });
    map.addControl(new maplibregl.NavigationControl({ visualizePitch: true }), "top-right");
    darkMode.current = offline;
    mapRef.current = map;

    const setup = () => addDataLayers(map, receiverRef.current, (i) => onSelectRef.current(i));

    map.on("load", setup);
    map.on("style.load", () => {
      // setStyle() wipes custom sources/layers; rebuild them.
      setup();
    });

    map.on("error", () => {
      if (darkMode.current) return;
      tileErrors.current += 1;
      if (tileErrors.current >= 3) {
        darkMode.current = true;
        tileErrors.current = 0;
        setTilesOkRef.current(false);
        map.setStyle(DARK_STYLE);
      }
    });

    const onOnline = () => {
      if (!darkMode.current) return;
      darkMode.current = false;
      tileErrors.current = 0;
      setTilesOkRef.current(true);
      map.setStyle(OSM_STYLE);
    };
    window.addEventListener("online", onOnline);

    return () => {
      window.removeEventListener("online", onOnline);
      map.remove();
      mapRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // ── push aircraft/trail updates ──────────────────────────────
  useEffect(() => {
    aircraftRef.current = dash.aircraft;
    const map = mapRef.current;
    if (!map) return;
    const update = () => {
      const m = mapRef.current;
      if (!m || !m.isStyleLoaded()) return;
      const features: GeoJSON.Feature[] = [];
      const trailFeatures: GeoJSON.Feature[] = [];
      for (const a of aircraftRef.current.values()) {
        if (a.lat == null || a.lon == null) continue;
        const kind = statusOf(a);
        features.push({
          type: "Feature",
          properties: {
            icao: a.icao,
            icon: `ac-${kind}`,
            track: a.track_deg ?? 0,
            flagged: kind !== "clean",
            label: a.callsign ?? a.icao,
          },
          geometry: { type: "Point", coordinates: [a.lon, a.lat] },
        });
        if (a.trail.length > 1) {
          trailFeatures.push({
            type: "Feature",
            properties: { color: STATUS_COLOR[kind], icao: a.icao },
            geometry: {
              type: "LineString",
              coordinates: a.trail.map((p) => [p.lon, p.lat]),
            },
          });
        }
      }
      const src = m.getSource("aircraft") as maplibregl.GeoJSONSource | undefined;
      src?.setData({ type: "FeatureCollection", features });
      const tsrc = m.getSource("trails") as maplibregl.GeoJSONSource | undefined;
      tsrc?.setData({ type: "FeatureCollection", features: trailFeatures });
    };
    const raf = requestAnimationFrame(update);
    return () => cancelAnimationFrame(raf);
  }, [dash.aircraft]);

  // ── focus selected aircraft ──────────────────────────────────
  useEffect(() => {
    const map = mapRef.current;
    if (!map || !dash.selectedIcao) return;
    const a = dash.aircraft.get(dash.selectedIcao);
    if (a?.lat != null && a?.lon != null) {
      map.flyTo({ center: [a.lon, a.lat], zoom: Math.max(map.getZoom(), 9), duration: 800 });
    }
  }, [dash.selectedIcao, dash.aircraft]);

  return (
    <div
      ref={containerRef}
      className="map-container"
      role="application"
      aria-label="Aircraft position map"
    />
  );
}
