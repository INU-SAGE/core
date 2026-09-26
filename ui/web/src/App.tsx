import { Link, NavLink, Navigate, Route, Routes } from "react-router-dom";
import TargetsPage from "./pages/TargetsPage";
import TargetRunsPage from "./pages/TargetRunsPage";
import RunPage from "./pages/RunPage";
import ScansPage from "./pages/ScansPage";
import ScanDetailPage from "./pages/ScanDetailPage";

export default function App() {
  return (
    <div className="shell">
      <aside className="rail">
        <Link to="/targets" className="rail-brand" aria-label="SAGE 홈">SAGE</Link>
        <nav className="rail-nav" aria-label="주 메뉴">
          <NavLink to="/targets" className="rail-link">Target</NavLink>
          <NavLink to="/scans" className="rail-link">스캔</NavLink>
        </nav>
      </aside>
      <main className="workspace">
        <div className="canvas">
          <Routes>
            <Route path="/" element={<Navigate to="/targets" replace />} />
            <Route path="/targets" element={<TargetsPage />} />
            <Route path="/targets/:target" element={<TargetRunsPage />} />
            <Route path="/targets/:target/:run" element={<RunPage />} />
            <Route path="/scans" element={<ScansPage />} />
            <Route path="/scans/:scanId" element={<ScanDetailPage />} />
            <Route path="*" element={<div className="blank"><strong>페이지를 찾을 수 없습니다.</strong>왼쪽 메뉴에서 대상 또는 스캔을 선택하세요.</div>} />
          </Routes>
        </div>
      </main>
    </div>
  );
}
