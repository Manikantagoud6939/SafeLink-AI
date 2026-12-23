/**
 * SafeLink AI 3.0 — Privacy-Safe Service Worker
 * Security Guarantee:
 * - Caches ONLY static shell & offline educational content.
 * - NEVER caches /api/* responses, POST scan submissions, PDFs, or private user input.
 */
"use strict";

const CACHE_NAME = "safelink-shell-v12.0.0";
const OFFLINE_ASSETS = [
  "/static/offline.html",
  "/static/safelink-logo.svg",
  "/static/manifest.webmanifest",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(OFFLINE_ASSETS)).then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("message", (event) => {
  if (event.data && event.data.type === "SKIP_WAITING") {
    self.skipWaiting();
  }
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  const url = new URL(req.url);

  // Strict privacy & safety rule: never cache non-GET, cross-origin, or ANY /api/* traffic
  if (req.method !== "GET") return;
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api/")) return;

  // Serve cached static educational/icon assets cache-first; navigation uses network-first with offline guide fallback
  if (OFFLINE_ASSETS.includes(url.pathname)) {
    event.respondWith(
      caches.match(req).then((cached) => cached || fetch(req))
    );
    return;
  }

  if (req.mode === "navigate") {
    event.respondWith(
      fetch(req).catch(() => caches.match("/static/offline.html"))
    );
  }
});
