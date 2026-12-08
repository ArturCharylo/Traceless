import { useState } from "react";
import { ping } from "./services/ipc";

export default function App() {
  const [status, setStatus] = useState("Not connected");

  async function checkConnection() {
    try {
      setStatus(await ping());
    } catch {
      setStatus("Connection check failed");
    }
  }

  return (
    <main className="app-shell">
      <section className="chat-panel" aria-labelledby="app-title">
        <h1 id="app-title">Traceless</h1>
        <p>Secure messaging scaffold</p>
        <button className="connection-button" onClick={checkConnection}>
          Check connection
        </button>
        <p className="connection-status" role="status">
          {status}
        </p>
      </section>
    </main>
  );
}
