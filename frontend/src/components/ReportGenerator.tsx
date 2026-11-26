import React from "react";

type Props = {
  scanId: string;
  apiKey: string;
  enabled: boolean;
};

type ReportFormat = "json" | "csv" | "html" | "pdf";

export default function ReportGenerator({ scanId, apiKey, enabled }: Props): JSX.Element {
  const [error, setError] = React.useState("");
  const [loading, setLoading] = React.useState<ReportFormat | "">("");

  const exportReport = async (format: ReportFormat): Promise<void> => {
    setLoading(format);
    setError("");
    try {
      const response = await fetch(
        `/api/v1/report/${encodeURIComponent(scanId)}?format=${format}`,
        { headers: { "X-API-Key": apiKey } },
      );
      if (!response.ok) {
        throw new Error(`Report download failed (${response.status})`);
      }
      const report = await response.blob();
      const objectUrl = URL.createObjectURL(report);
      const anchor = document.createElement("a");
      anchor.href = objectUrl;
      anchor.download = `${scanId}-report.${format}`;
      document.body.append(anchor);
      anchor.click();
      anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    } catch (reportError) {
      setError(reportError instanceof Error ? reportError.message : "Report download failed");
    } finally {
      setLoading("");
    }
  };

  return (
    <section className="card">
      <h2>Download server-generated report</h2>
      <div className="row">
        {(["html", "pdf", "json", "csv"] as const).map((format) => (
          <button
            type="button"
            key={format}
            onClick={() => void exportReport(format)}
            disabled={!enabled || !apiKey || loading !== ""}
          >
            {loading === format ? "Preparing…" : format.toUpperCase()}
          </button>
        ))}
      </div>
      {error && <p className="error" role="alert">{error}</p>}
    </section>
  );
}
