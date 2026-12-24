/* C7 service worker: cache the app shell only.
   Live API / streaming endpoints (e.g. /chat NDJSON, /health, /auth/*)
   are never intercepted or cached. */
const CACHE_NAME = "c7-shell-v3";

/* Same-origin static files that make up the app shell.
   "/sw.js" is deliberately excluded: the service worker itself must
   always be fetched from the network, never served from cache. */
const APP_SHELL = ["/", "/index.html", "/manifest.json", "/favicon.ico"];
const SHELL_PATHS = new Set(APP_SHELL);

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) =>
        // Populate what we can; one missing asset must not block install.
        Promise.allSettled(APP_SHELL.map((url) => cache.add(url)))
      )
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key)))
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const { request } = event;
  if (request.method !== "GET") return; // let the network handle writes directly

  let url;
  try {
    url = new URL(request.url);
  } catch (_) {
    return;
  }
  if (url.origin !== self.location.origin) return; // cross-origin (CDN etc.): passthrough

  // Never serve the service worker itself from cache (also covers the
  // browser's update check): let it go straight to the network so
  // future SW updates don't get stuck on an old version.
  if (url.pathname === "/sw.js") return;

  const isNavigation = request.mode === "navigate";
  if (!isNavigation && !SHELL_PATHS.has(url.pathname)) {
    // Everything else — /chat, /health, /auth/*, /api/*, /run, /verify,
    // /nodes*, /github/*, ... — goes straight to the network, uncached.
    return;
  }

  event.respondWith(
    (async () => {
      const cache = await caches.open(CACHE_NAME);
      if (isNavigation) {
        // Network-first for page loads so updates land immediately,
        // falling back to the cached shell when offline.
        try {
          const fresh = await fetch(request);
          if (fresh && fresh.ok) cache.put("/index.html", fresh.clone());
          return fresh;
        } catch (_) {
          const cached = (await cache.match("/index.html")) || (await cache.match("/"));
          if (cached) return cached;
          throw _;
        }
      }
      // Cache-first for static shell assets, refreshed on miss.
      const cached = await cache.match(request);
      if (cached) return cached;
      const fresh = await fetch(request);
      if (fresh && fresh.ok) cache.put(request, fresh.clone());
      return fresh;
    })()
  );
});
