/* sw.js — service worker for the PWA vault demo (scope: /, the site root).
 *
 * Deliberately conservative: it only caches the vault app shell. Navigations
 * to /pwa-vault.html are network-first with a cache fallback, so an offline
 * reload still boots; the shell assets are cache-first. Every other request
 * (the rest of the gallery, any API) is passed straight to the network.
 */
const CACHE = 'vault-shell-v1';
const SHELL = [
  '/pwa-vault.html',
  '/manifest.webmanifest',
  '/assets/gallery.css',
  '/assets/pwa-icon-192.png',
  '/assets/pwa-icon-512.png',
];
const SHELL_SET = new Set(SHELL);

self.addEventListener('install', (e) => {
  e.waitUntil(
    caches.open(CACHE)
      .then((cache) => cache.addAll(SHELL))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  // Navigation to the vault: network-first, cache fallback keeps it alive offline.
  if (req.mode === 'navigate' && url.pathname === '/pwa-vault.html') {
    e.respondWith(
      fetch(req)
        .then((res) => {
          const copy = res.clone();
          caches.open(CACHE).then((cache) => cache.put('/pwa-vault.html', copy));
          return res;
        })
        .catch(() => caches.match('/pwa-vault.html').then((hit) => hit || Response.error())),
    );
    return;
  }

  // Precached shell assets: cache-first.
  if (SHELL_SET.has(url.pathname)) {
    e.respondWith(
      caches.match(req).then((hit) => hit || fetch(req).then((res) => {
        const copy = res.clone();
        caches.open(CACHE).then((cache) => cache.put(req, copy));
        return res;
      })),
    );
    return;
  }

  // Everything else: straight to the network, untouched.
});