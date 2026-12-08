// Entry point: picks the page from the URL hash (see router.ts).
import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { UploadPage } from "./pages/Upload";
import { AnalysisPage } from "./pages/Analysis";
import { parseHash, type Route } from "./router";
import "./styles.css";

function App() {
  const [route, setRoute] = useState(parseHash);
  useEffect(() => {
    const onChange = () => setRoute(parseHash());
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return (
    <div className="app">
      <header className="topbar">
        <a className="brand" href="#/">
          <svg viewBox="0 0 32 32" width="26" height="26" aria-hidden>
            <rect width="32" height="32" rx="7" fill="var(--accent)" />
            <path d="M7 20l5-8 5 6 4-5 4 7" stroke="white" strokeWidth="2.5" fill="none" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <span>PCAP API Analyzer</span>
        </a>
        <span className="topbar-sub">URLs · endpoints · security findings from packet captures</span>
      </header>
      <main>
        {route.analysisId ? <AnalysisPage route={route as Route & { analysisId: string }} /> : <UploadPage />}
      </main>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(<App />);
