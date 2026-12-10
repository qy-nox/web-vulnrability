import { render, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import RealTimeMonitor from "./RealTimeMonitor";

describe("RealTimeMonitor", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("uses a single-use ticket instead of putting the API key in the WebSocket URL", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ ticket: "single-use-ticket" }),
    });
    const socketMock = vi.fn().mockImplementation(() => ({ close: vi.fn() }));
    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("WebSocket", socketMock);

    render(<RealTimeMonitor apiKey="secret-test-key" />);

    await waitFor(() => expect(socketMock).toHaveBeenCalledTimes(1));
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/ws-ticket",
      expect.objectContaining({
        method: "POST",
        headers: { "X-API-Key": "secret-test-key" },
      }),
    );
    expect(socketMock).toHaveBeenCalledWith(expect.stringContaining("?ticket=single-use-ticket"));
    expect(socketMock).not.toHaveBeenCalledWith(expect.stringContaining("secret-test-key"));
  });
});
