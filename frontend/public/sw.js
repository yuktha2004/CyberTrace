
const CACHE_PREFIX = "cybertrace-pwa-";
const CACHE_NAME = CACHE_PREFIX + "v3-69615f0befec8c33";

const PUBLIC_ASSETS = [
  "/assets/AIAssistant-BRTafANQ.js",
  "/assets/Auth-Be_N3lkW.css",
  "/assets/Auth-DdUx7Ak1.js",
  "/assets/CorrelationDashboard-BbRzTvXg.css",
  "/assets/CorrelationDashboard-Bl4RkKk-.js",
  "/assets/Dashboard-BA_cjnyr.js",
  "/assets/FileScanner-DtoVyl2k.js",
  "/assets/MessageScanner-CHEYp0ie.js",
  "/assets/ScreenshotScanner-C5M9q0dJ.js",
  "/assets/ThreatGlobe-BPpr0f-M.css",
  "/assets/ThreatGlobe-DTD2CSsO.js",
  "/assets/ThreatIntelligenceExplorer-DEWeattQ.js",
  "/assets/assistantLanguage-BGf34UgX.js",
  "/assets/index-ZDuEguQv.css",
  "/assets/index-sg_6yqia.js",
  "/assets/jsx-runtime-D3jfb0Ew.js",
  "/index.html",
  "/manifest.webmanifest",
  "/offline.html",
  "/pwa-icons/apple-touch-icon.png",
  "/pwa-icons/icon-192.png",
  "/pwa-icons/icon-512.png",
  "/pwa-icons/maskable-512.png"
];
const ALLOWED = new Set(PUBLIC_ASSETS);

self.addEventListener("install", event => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE_NAME);

    try {
      for (const path of PUBLIC_ASSETS) {
        const response = await fetch(path, {
          cache: "no-store",
          credentials: "omit",
          redirect: "error"
        });

        if (!response.ok) {
          throw new Error("Cache failed: " + path);
        }

        const type = response.headers.get("Content-Type") || "";

        if (path.endsWith(".js") && !/javascript|ecmascript/i.test(type)) {
          throw new Error("Invalid JavaScript: " + path);
        }

        if (path.endsWith(".css") && !type.includes("text/css")) {
          throw new Error("Invalid stylesheet: " + path);
        }

        await cache.put(path, response);
      }
    } catch (error) {
      await caches.delete(CACHE_NAME);
      throw error;
    }
  })());
});

self.addEventListener("activate", event => {
  event.waitUntil((async () => {
    for (const name of await caches.keys()) {
      if (name.startsWith(CACHE_PREFIX) &&
          name !== CACHE_NAME) {
        await caches.delete(name);
      }
    }

    await self.clients.claim();
  })());
});

self.addEventListener("fetch", event => {
  const request = event.request;
  const url = new URL(request.url);

  if (request.method !== "GET" ||
      url.origin !== self.location.origin ||
      request.headers.has("Authorization") ||
      url.pathname === "/api" ||
      url.pathname.startsWith("/api/")) {
    return;
  }

  if (request.mode === "navigate") {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE_NAME);

      try {
        const response = await fetch(request, {
          cache: "no-store",
          signal: AbortSignal.timeout(8000)
        });

        if (response.ok || response.status < 500) {
          return response;
        }
      } catch {
        // Use cached local workspace.
      }

      if (url.pathname !== "/offline") {
        return Response.redirect(
          new URL("/offline", self.location.origin),
          302
        );
      }

      return (
        await cache.match("/index.html") ||
        await cache.match("/offline.html") ||
        new Response("Offline cache unavailable.", {
          status: 503
        })
      );
    })());

    return;
  }

  if (ALLOWED.has(url.pathname) && !url.search) {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE_NAME);

      return await cache.match(url.pathname) ||
        fetch(request);
    })());
  }
});
