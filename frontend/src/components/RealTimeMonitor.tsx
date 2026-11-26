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

    const append = (message: string): void => {
      setEvents((current) => [...current, { at: new Date().toLocaleTimeString(), message }].slice(-MAX_EVENTS));
    };

    const connect = (): void => {
      if (stopped) return;
      const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
      const socketUrl = `${protocol}//${window.location.host}/ws/alerts?api_key=${encodeURIComponent(apiKey)}`;
      socket = new WebSocket(socketUrl);
      setConnection("Connecting");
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
        retryTimer = window.setTimeout(connect, retryDelay);
        retryDelay = Math.min(retryDelay * 2, 30_000);
      };
    };

    connect();
    return () => {
      stopped = true;
      window.clearTimeout(retryTimer);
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
