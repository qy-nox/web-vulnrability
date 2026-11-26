import React from "react";
import ScannerInterface from "./components/ScannerInterface";
import VulnerabilityDisplay from "./components/VulnerabilityDisplay";
import ReportGenerator from "./components/ReportGenerator";
import RealTimeMonitor from "./components/RealTimeMonitor";
import "./styles.css";

export default function App(): JSX.Element {
  const [apiKey, setApiKey] = React.useState("");
  const [progress, setProgress] = React.useState(0);
  const [scanId, setScanId] = React.useState("");
  const [scanComplete, setScanComplete] = React.useState(false);

  const handleScanStarted = (id: string): void => {
    setScanId(id);
    setScanComplete(false);
    setProgress(0);
  };

  return (
    <main className="container">
      <header>
        <h1>Passive Web Vulnerability Scanner</h1>
        <p className="subtle">
          Review evidence from 16 implemented passive checks. Authorized use only.
        </p>
      </header>
      <ScannerInterface
        apiKey={apiKey}
        progress={progress}
        onApiKeyChange={setApiKey}
        onScanStarted={handleScanStarted}
        onProgress={setProgress}
        onScanCompleted={() => setScanComplete(true)}
      />
      <VulnerabilityDisplay
        scanId={scanId}
        apiKey={apiKey}
        enabled={scanComplete}
      />
      <ReportGenerator scanId={scanId} apiKey={apiKey} enabled={scanComplete} />
      <RealTimeMonitor apiKey={apiKey} />
    </main>
  );
}
