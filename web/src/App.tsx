import MapView from "./components/MapView";
import AlertPanel from "./components/AlertPanel";
import AttackPanel from "./components/AttackPanel";
import BottomBar from "./components/BottomBar";
import { useDashboard } from "./useDashboard";

export default function App() {
  const dash = useDashboard();

  return (
    <div className="app">
      <header className="topbar">
        <h1>
          SpoofWatch <span className="subtitle">live ADS-B spoofing detection</span>
        </h1>
        <div className="topbar-right">
          {!dash.connected && <span className="warn-tag">reconnecting…</span>}
          {dash.synthetic && <span className="synthetic-tag">synthetic sim data</span>}
        </div>
      </header>
      <div className="main">
        <div className="map-wrap">
          <MapView
            dash={dash}
            onSelect={dash.select}
            setTilesOk={dash.setTilesOk}
            receiver={dash.receiver}
          />
          <AttackPanel dash={dash} refreshMetrics={dash.refreshMetrics} />
        </div>
        <AlertPanel dash={dash} onSelect={dash.select} />
      </div>
      <BottomBar dash={dash} />
    </div>
  );
}
