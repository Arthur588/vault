/*
 * Service Worker for the Vault Gallery PWA.
 *
 * This worker caches the application shell so that the site can be
 * installed and used offline.  No analytics, remote fonts or other
 * network requests are permitted.  All fetches are served from cache
 * whenever possible.  On install a small set of core files is
 * pre‑cached.  On activation any old caches are purged.
 */

const CACHE_NAME = 'vault-gallery-v1';
const ASSETS = [
  './',
  './index.html',
  './style.css',
  './main.js',
  './manifest.json',
  './icons/icon-192.png',
  './icons/icon-512.png'
];

self.addEventListener('install', event => {
  // Precache critical resources during installation.
  event.waitUntil(
    caches.open(CACHE_NAME).then(cache => {
      return cache.addAll(ASSETS);
    })
  );
});

self.addEventListener('activate', event => {
  // Remove any old caches on activation.
  event.waitUntil(
    caches.keys().then(keys => {
      return Promise.all(keys.map(key => {
        if (key !== CACHE_NAME) {
          return caches.delete(key);
        }
      }));
    })
  );
});

self.addEventListener('fetch', event => {
  // Only handle GET requests; ignore any non‑GET requests to avoid
  // interfering with IndexedDB or other APIs.
  if (event.request.method !== 'GET') {
    return;
  }

  event.respondWith(
    caches.match(event.request).then(cached => {
      // Always return cached response if we have it.  If not, try to
      // fetch from network.  Since this application is meant to run
      // offline, network fetches are minimal and only occur on first
      // load or when updating the service worker.
      if (cached) {
        return cached;
      }
      return fetch(event.request)
        .then(response => {
          // We do not cache dynamic fetch responses in order to avoid
          // inadvertently storing external resources.  Return the
          // network response directly.
          return response;
        })
        .catch(() => {
          // If network fetch fails (likely offline), return the shell
          // page so the app can still run.  This keeps the app usable
          // even if the user refreshes while offline.
          return caches.match('./index.html');
        });
    })
  );
});