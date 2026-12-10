import React from "react";

type Props = {
  apiKey: string;
};

type MonitorEvent = {
  at: string;
  message: string;
};

const MAX_EVENTS = 100;

export default function RealTimeMonitor({ apiKey }: Props): JSX.Element {
  const [connection, setConnection] = React.useState("Disconnected");
  const [events, setEvents] = React.useState<MonitorEvent[]>([]);

  React.useEffect(() => {
    if (!apiKey) {
      setConnection("Enter an API key to connect");
      return;
    }

    let stopped = false;
    let retryTimer = 0;
    let retryDelay = 1000;
    let socket: WebSocket | undefined;
    let ticketRequest: AbortController | undefined;

    const append = (message: string): void => {
      setEvents((current) => [...current, { at: new Date().toLocaleTimeString(), message }].slice(-MAX_EVENTS));
    };

    const scheduleReconnect = (): void => {
      retryTimer = window.setTimeout(connect, retryDelay);
      retryDelay = Math.min(retryDelay * 2, 30_000);
    };

    const connect = async (): Promise<void> => {
      if (stopped) return;
      setConnection("Connecting");
      ticketRequest = new AbortController();
      try {
        const response = await fetch("/api/v1/ws-ticket", {
          method: "POST",
          headers: { "X-API-Key": apiKey },
          signal: ticketRequest.signal,
        });
        if (!response.ok) throw new Error(`Ticket request failed (${response.status})`);
        const payload: unknown = await response.json();
        if (
          !payload ||
          typeof payload !== "object" ||
          !("ticket" in payload) ||
          typeof payload.ticket !== "string"
        ) {
          throw new Error("Ticket response is invalid");
        }
        if (stopped) return;

        const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
        const socketUrl = `${protocol}//${window.location.host}/ws/alerts?ticket=${encodeURIComponent(payload.ticket)}`;
        socket = new WebSocket(socketUrl);
      } catch {
        if (stopped) return;
        setConnection("Connection error; reconnecting");
        scheduleReconnect();
        return;
      }
      socket.onopen = () => {
        retryDelay = 1000;
        setConnection("Connected");
        append("WebSocket connected");
      };
      socket.onmessage = (event: MessageEvent<string>) => append(event.data);
      socket.onerror = () => {
        setConnection("Connection error; reconnecting");
        socket?.close();
      };
      socket.onclose = () => {
        setConnection("Disconnected; reconnecting");
        if (stopped) return;
        scheduleReconnect();
      };
    };

    connect();
    return () => {
      stopped = true;
      window.clearTimeout(retryTimer);
      ticketRequest?.abort();
      socket?.close();
    };
  }, [apiKey]);

  return (
    <section className="card">
      <h2>Live scan events</h2>
      <p role="status">{connection}</p>
      <ol className="event-log" aria-live="polite">
        {events.map((event, index) => (
          <li key={`${event.at}-${index}`}>
            <time>{event.at}</time> {event.message}
          </li>
        ))}
      </ol>
    </section>
  );
}
