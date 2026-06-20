import { useEffect, useState } from "react";
import { getHealth } from "./api";

function App() {
  const [status, setStatus] = useState<string>("Sprawdzanie...");

  useEffect(() => {
    getHealth()
      .then((data) => setStatus(data.status))
      .catch(() => setStatus("Błąd połączenia z backendem"));
  }, []);

  return (
    <div style={{ padding: "2rem", fontFamily: "sans-serif" }}>
      <h1>Password Manager</h1>
      <p>
        Status backendu: <strong>{status}</strong>
      </p>
    </div>
  );
}

export default App;