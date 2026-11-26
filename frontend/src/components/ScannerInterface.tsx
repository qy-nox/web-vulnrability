import React from "react";

type Props = {
  apiKey: string;
  progress: number;
  onApiKeyChange: (value: string) => void;
  onScanStarted: (scanId: string) => void;
  onProgress: (progress: number) => void;
  onScanCompleted: () => void;
};

type ScanResponse = {
  scan_id: string;
  status: string;
};

type ScanStatusResponse = {
  status: string;
  progress: number;
};

async function errorMessage(response: Response): Promise<string> {
  const body: unknown = await response.json().catch(() => null);
  if (typeof body === "object" && body !== null && "detail" in body) {
    return String(body.detail);
  }
  return `Request failed (${response.status})`;
}

export default function ScannerInterface({
  apiKey,
  progress,
  onApiKeyChange,
  onScanStarted,
  onProgress,
  onScanCompleted,
}: Props): JSX.Element {
  const [url, setUrl] = React.useState("");
  const [verificationToken, setVerificationToken] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  const [statusMessage, setStatusMessage] = React.useState("Ready.");
  const [error, setError] = React.useState("");

  const startScan = async (event: React.FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    setLoading(true);
    setError("");
    onProgress(0);

    try {
      const scanResponse = await fetch("/api/v1/scan", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": apiKey,
        },
        body: JSON.stringify({ url, verification_token: verificationToken || null }),
      });
      if (!scanResponse.ok) {
        throw new Error(await errorMessage(scanResponse));
      }
      const scanData = (await scanResponse.json()) as ScanResponse;
      onScanStarted(scanData.scan_id);
      setStatusMessage(`Scan ${scanData.status}. Waiting for progress…`);

      const deadline = Date.now() + 180_000;
      while (Date.now() < deadline) {
        await new Promise((resolve) => window.setTimeout(resolve, 1000));
        const statusResponse = await fetch(
          `/api/v1/scans/${encodeURIComponent(scanData.scan_id)}`,
          { headers: { "X-API-Key": apiKey } },
        );
        if (!statusResponse.ok) {
          throw new Error(await errorMessage(statusResponse));
        }
        const scanStatus = (await statusResponse.json()) as ScanStatusResponse;
        onProgress(scanStatus.progress);
        setStatusMessage(`Scan ${scanStatus.status}: ${scanStatus.progress}%`);
        if (scanStatus.status === "completed") {
          onProgress(100);
          onScanCompleted();
          setStatusMessage(`Scan completed: ${scanData.scan_id}`);
          return;
        }
        if (scanStatus.status === "failed") {
          throw new Error("The scan failed. Check the server logs for details.");
        }
      }
      throw new Error("Timed out waiting for the scan to finish.");
    } catch (scanError) {
      const message = scanError instanceof Error ? scanError.message : "Unexpected scan error";
      setError(message);
      setStatusMessage("Scan did not complete.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <section className="card">
      <h2>Start an authorized scan</h2>
      <form className="scan-form" onSubmit={(event) => void startScan(event)}>
        <label htmlFor="api-key">API key</label>
        <input
          id="api-key"
          type="password"
          autoComplete="off"
          value={apiKey}
          onChange={(event) => onApiKeyChange(event.target.value)}
          required
        />
        <label htmlFor="target-url">Target URL</label>
        <input
          id="target-url"
          type="url"
          value={url}
          onChange={(event) => setUrl(event.target.value)}
          placeholder="https://target.example"
          required
        />
        <label htmlFor="verification-token">Ownership verification token</label>
        <input
          id="verification-token"
          value={verificationToken}
          onChange={(event) => setVerificationToken(event.target.value)}
          autoComplete="off"
          required
        />
        <p className="subtle">
          Place this token at <code>/.well-known/scanner-verify.txt</code> or in the target&apos;s DNS TXT
          record as <code>scanner-verify=&lt;token&gt;</code>.
        </p>
        <button type="submit" disabled={loading}>
          {loading ? "Scanning…" : "Start scan"}
        </button>
      </form>
      <div
        className="progress"
        role="progressbar"
        aria-label="Scan progress"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={progress}
      >
        <div className="progress-bar" style={{ width: `${progress}%` }} />
      </div>
      <p role="status">{statusMessage}</p>
      {error && <p className="error" role="alert">{error}</p>}
    </section>
  );
}
