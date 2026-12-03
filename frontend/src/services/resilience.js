
import { useEffect, useState } from "react";
import { API_URL } from "../config/api";

// Requests are never automatically replayed.
export async function resilientFetch(url, options = {}) {
  const timeout = AbortSignal.timeout(30000);

  const signal = options.signal
    ? AbortSignal.any([options.signal, timeout])
    : timeout;

  return fetch(url, { ...options, signal });
}

export function useServiceHealth() {
  const [status, setStatus] = useState("checking");

  useEffect(() => {
    let active = true;
    let running = false;
    let timer;
    let controller;

    async function check() {
      if (!active || running) return;

      clearTimeout(timer);

      if (!navigator.onLine) {
        setStatus("offline");
        timer = setTimeout(check, 30000);
        return;
      }

      running = true;
      controller = new AbortController();

      try {
        const response = await fetch(
          `${API_URL}/health`,
          {
            cache: "no-store",
            signal: AbortSignal.any([
              controller.signal,
              AbortSignal.timeout(15000)
            ])
          }
        );

        const data = response.ok
          ? await response.json()
          : null;

        if (active) {
          setStatus(
            response.ok && data
              ? "reachable"
              : "degraded"
          );
        }
      } catch {
        if (active) {
          setStatus(
            navigator.onLine
              ? "degraded"
              : "offline"
          );
        }
      } finally {
        running = false;

        if (active) {
          timer = setTimeout(check, 30000);
        }
      }
    }

    function offline() {
      controller?.abort();
      setStatus("offline");
    }

    function visible() {
      if (document.visibilityState === "visible") {
        check();
      }
    }

    check();

    window.addEventListener("online", check);
    window.addEventListener("offline", offline);
    document.addEventListener("visibilitychange", visible);

    return () => {
      active = false;
      clearTimeout(timer);
      controller?.abort();

      window.removeEventListener("online", check);
      window.removeEventListener("offline", offline);
      document.removeEventListener(
        "visibilitychange", visible
      );
    };
  }, []);

  return status;
}

export const serviceLabels = {
  checking: "CHECKING CONNECTION",
  reachable: "BACKEND REACHABLE",
  degraded: "SERVICE UNAVAILABLE",
  offline: "DEVICE OFFLINE"
};

export const serviceColors = {
  checking: "#94a3b8",
  reachable: "#34d399",
  degraded: "#fbbf24",
  offline: "#f87171"
};
