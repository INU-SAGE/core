import { NavLink, Navigate, Route, Routes } from "react-router-dom";
import TargetsPage from "./pages/TargetsPage";
import TargetRunsPage from "./pages/TargetRunsPage";
import RunPage from "./pages/RunPage";
import ScansPage from "./pages/ScansPage";
import ScanDetailPage from "./pages/ScanDetailPage";

export default function App() {
  return (
    <div className="shell">
      <nav className="rail">
        <div className="rail-mark">SAGE</div>
        <NavLink to="/targets" className="rail-link">Targets</NavLink>
        <NavLink to="/scans" className="rail-link">Scans</NavLink>
        <p className="rail-note">
          Operator tool that can start scans. Bind it to 127.0.0.1 only.
        </p>
      </nav>
      <main className="canvas">
        <Routes>
          <Route path="/" element={<Navigate to="/targets" replace />} />
          <Route path="/targets" element={<TargetsPage />} />
          <Route path="/targets/:target" element={<TargetRunsPage />} />
          <Route path="/targets/:target/:run" element={<RunPage />} />
          <Route path="/scans" element={<ScansPage />} />
          <Route path="/scans/:scanId" element={<ScanDetailPage />} />
          <Route path="*" element={<div className="blank"><strong>No such page.</strong>Pick a target or a scan on the left.</div>} />
        </Routes>
      </main>
    </div>
  );
}
