/* Holerite MK/REP — service worker holerite-v11
   Tempo real: navegação rede-primeiro (versão nova entra sem limpar cache),
   Supabase NUNCA em cache (dado sempre fresco), estáticos stale-while-revalidate.
   Instalação tolera arquivo ausente no destino (tutorial/ícone preservado). */
var CACHE = "holerite-v11";
var FILES = [
    "./",
    "index.html",
    "mk-face-auth.js",
    "manifest.json",
    "icons/icon-180.png",
    "icons/icon-192.png",
    "icons/icon-512.png",
    "tutorial-holerite.mp3"
];
self.addEventListener("install", function (e) {
  e.waitUntil(caches.open(CACHE).then(function (c) {
    return Promise.allSettled(FILES.map(function (f) {
      return c.add(new Request(f, { cache: "reload" }));
    }));
  }).then(function () { return self.skipWaiting(); }));
});
self.addEventListener("activate", function (e) {
  e.waitUntil(caches.keys().then(function (keys) {
    return Promise.all(keys.filter(function (k) { return k !== CACHE && k.indexOf("holerite-") === 0; }).map(function (k) { return caches.delete(k); }));
  }).then(function () { return self.clients.claim(); }));
});
self.addEventListener("fetch", function (e) {
  if (e.request.method !== "GET") return;
  var url = new URL(e.request.url);
  if (url.hostname.indexOf("supabase.co") !== -1) return; /* dados: sempre rede */
  if (url.origin !== self.location.origin) return; /* CDN etc.: rede */
  if (e.request.mode === "navigate") {
    e.respondWith(fetch(e.request).then(function (res) {
      var copia = res.clone();
      caches.open(CACHE).then(function (c) { c.put("index.html", copia); });
      return res;
    }).catch(function () { return caches.match("index.html"); }));
    return;
  }
  e.respondWith(caches.match(e.request, { ignoreSearch: true }).then(function (hit) {
    var rede = fetch(e.request).then(function (res) {
      if (res && res.ok) {
        var copia = res.clone();
        caches.open(CACHE).then(function (c) { c.put(e.request, copia); });
      }
      return res;
    }).catch(function () { return hit; });
    return hit || rede;
  }));
});
self.addEventListener("message", function (e) {
  if (e.data && e.data.type === "SKIP_WAITING") self.skipWaiting();
});
