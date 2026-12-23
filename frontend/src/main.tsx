import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import App from "./App";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { takePairingCode } from "./lib/pairing";

// First of all, so the code is in the address bar as briefly as possible.
const pairingCode = takePairingCode();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ErrorBoundary sectionName="OpenWrt Watchdog">
      <App initialPairingCode={pairingCode} />
    </ErrorBoundary>
  </StrictMode>
);
