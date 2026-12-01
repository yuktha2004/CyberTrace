import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";

import "./index.css";
import App from "./App.jsx";
import AppErrorBoundary from "./AppErrorBoundary.jsx";
import "./Performance.css";

createRoot(document.getElementById("root")).render(
  <StrictMode>
    <BrowserRouter>
      <AppErrorBoundary>
        <App />
      </AppErrorBoundary>
    </BrowserRouter>
  </StrictMode>
);

// CyberTrace PWA service worker registration
function registerServiceWorker() {
  if (!import.meta.env.PROD) {
    return;
  }

  if (!("serviceWorker" in navigator)) {
    return;
  }

  if (!window.isSecureContext) {
    console.warn(
      "[CyberTrace PWA] Secure context required."
    );

    return;
  }

  navigator.serviceWorker
    .register("/sw.js", {
      scope: "/",
      updateViaCache: "none",
    })
    .then((registration) => {
      console.info(
        "[CyberTrace PWA] Service worker registered:",
        registration.scope
      );
    })
    .catch((error) => {
      console.error(
        "[CyberTrace PWA] Registration failed:",
        error
      );
    });
}

if (document.readyState === "complete") {
  registerServiceWorker();
} else {
  window.addEventListener(
    "load",
    registerServiceWorker,
    { once: true }
  );
}