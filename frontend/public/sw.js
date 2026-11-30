const CACHE_NAME = "cybertrace-pwa-v2";
const CACHE_PREFIX = "cybertrace-pwa-";

const OFFLINE_PAGE = "/offline.html";

const PUBLIC_ASSETS = [
    OFFLINE_PAGE,
    "/manifest.webmanifest",
    "/pwa-icons/icon-192.png",
    "/pwa-icons/icon-512.png",
    "/pwa-icons/maskable-512.png",
    "/pwa-icons/apple-touch-icon.png"
];

// Install service worker
self.addEventListener("install", (event) => {
    event.waitUntil(
        (async () => {
            const cache = await caches.open(CACHE_NAME);

            for (const asset of PUBLIC_ASSETS) {
                const response = await fetch(asset, {
                    cache: "no-store",
                    credentials: "omit"
                });

                if (!response.ok) {
                    throw new Error(
                        "Unable to cache asset: " + asset
                    );
                }

                if (asset === OFFLINE_PAGE) {
                    const html = await response.clone().text();

                    if (
                        !html.trim() ||
                        !html.includes("CyberTrace | Offline")
                    ) {
                        throw new Error(
                            "Invalid offline fallback page"
                        );
                    }
                }

                await cache.put(asset, response);
            }

            await self.skipWaiting();
        })()
    );
});

// Activate service worker
self.addEventListener("activate", (event) => {
    event.waitUntil(
        (async () => {
            const cacheNames = await caches.keys();

            await Promise.all(
                cacheNames
                    .filter(
                        (name) =>
                            name.startsWith(CACHE_PREFIX) &&
                            name !== CACHE_NAME
                    )
                    .map((name) => caches.delete(name))
            );

            await self.clients.claim();
        })()
    );
});

// Retrieve the offline fallback page
async function getOfflineResponse() {
    try {
        const cache = await caches.open(CACHE_NAME);

        const response = await cache.match(OFFLINE_PAGE);

        if (response) {
            const html = await response.text();

            if (html.trim()) {
                return new Response(html, {
                    status: 200,
                    headers: {
                        "Content-Type": "text/html; charset=UTF-8",
                        "Cache-Control": "no-store"
                    }
                });
            }
        }
    } catch (error) {
        console.error(
            "[CyberTrace PWA] Offline cache error:",
            error
        );
    }

    // Emergency fallback if the cached page is unavailable
    return new Response(
        `<!doctype html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport"
                  content="width=device-width, initial-scale=1">
            <title>CyberTrace | Offline</title>
        </head>
        <body style="
            margin:0;
            padding:40px 20px;
            background:#07111f;
            color:#e2e8f0;
            font-family:Arial,sans-serif;
            text-align:center;
        ">
            <h1 style="color:#38bdf8">CyberTrace</h1>
            <h2>You're currently offline</h2>
            <p>Please reconnect to access CyberTrace.</p>
            <p>Avoid opening suspicious links or sharing OTPs.</p>
            <a href="/" style="color:#38bdf8">
                Retry Connection
            </a>
        </body>
        </html>`,
        {
            status: 503,
            headers: {
                "Content-Type": "text/html; charset=UTF-8",
                "Cache-Control": "no-store"
            }
        }
    );
}

// Handle network requests
self.addEventListener("fetch", (event) => {
    const request = event.request;
    const url = new URL(request.url);

    // Never intercept non-GET requests
    if (request.method !== "GET") {
        return;
    }

    // Never intercept external requests
    if (url.origin !== self.location.origin) {
        return;
    }

    // Never intercept backend API requests
    if (
        url.pathname === "/api" ||
        url.pathname.startsWith("/api/")
    ) {
        return;
    }

    // Never intercept authorized requests
    if (request.headers.has("Authorization")) {
        return;
    }

    // Network-first navigation
    if (request.mode === "navigate") {
        event.respondWith(
            (async () => {
                try {
                    const response = await fetch(request, {
                        cache: "no-store"
                    });

                    if (response.status >= 500) {
                        return getOfflineResponse();
                    }

                    return response;
                } catch {
                    return getOfflineResponse();
                }
            })()
        );

        return;
    }

    // Cache only explicitly approved public assets
    if (
        PUBLIC_ASSETS.includes(url.pathname) &&
        url.search === ""
    ) {
        event.respondWith(
            (async () => {
                const cache = await caches.open(CACHE_NAME);

                const cachedResponse =
                    await cache.match(url.pathname);

                if (cachedResponse) {
                    return cachedResponse;
                }

                return fetch(request);
            })()
        );
    }

    // All other requests use normal browser networking
});