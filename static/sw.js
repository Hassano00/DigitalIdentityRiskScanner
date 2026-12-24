/* Digital Identity Risk Scanner service worker.
 *
 * It caches ONLY public static assets (CSS, JavaScript, icons, fonts) and a
 * static offline page. Dynamic pages, scans, account data, API responses and
 * anything from other origins are never cached, so private data cannot leak
 * through the Cache Storage. Bump CACHE_NAME when the static assets change. */
"use strict";

var CACHE_NAME = "dirs-static-v2";
var MAX_ENTRIES = 60;
var CORE_ASSETS = [
    "/static/style.css",
    "/static/i18n.js",
    "/static/ui.js",
    "/static/password.js",
    "/static/app.js",
    "/static/password-generator.js",
    "/static/charts.js",
    "/static/identity-graph.js",
    "/static/vendor/chart.umd.min.js",
    "/static/icons/icon-192.png",
    "/static/icons/icon-512.png",
    "/static/offline.html"
];

function trimCache(cache) {
    return cache.keys().then(function (keys) {
        if (keys.length <= MAX_ENTRIES) { return undefined; }
        return Promise.all(keys.slice(0, keys.length - MAX_ENTRIES).map(function (request) {
            return cache.delete(request);
        }));
    });
}

self.addEventListener("install", function (event) {
    event.waitUntil(
        caches.open(CACHE_NAME).then(function (cache) {
            return cache.addAll(CORE_ASSETS);
        }).then(function () {
            return self.skipWaiting();
        })
    );
});

self.addEventListener("activate", function (event) {
    event.waitUntil(
        caches.keys().then(function (names) {
            return Promise.all(names.map(function (name) {
                return name === CACHE_NAME ? undefined : caches.delete(name);
            }));
        }).then(function () {
            return self.clients.claim();
        })
    );
});

self.addEventListener("fetch", function (event) {
    var request = event.request;
    if (request.method !== "GET") { return; }
    var url;
    try { url = new URL(request.url); } catch (error) { return; }
    if (url.origin !== self.location.origin) { return; }

    // Navigations always go to the network (private pages are never cached);
    // only a static offline notice is shown when the network is unreachable.
    if (request.mode === "navigate") {
        event.respondWith(fetch(request).catch(function () {
            return caches.match("/static/offline.html");
        }));
        return;
    }

    // Everything outside /static/ (scans, API, account pages) stays online-only.
    if (url.pathname.indexOf("/static/") !== 0) { return; }

    event.respondWith(
        caches.match(request).then(function (cached) {
            if (cached) { return cached; }
            return fetch(request).then(function (response) {
                if (response && response.ok && response.type === "basic") {
                    var copy = response.clone();
                    caches.open(CACHE_NAME).then(function (cache) {
                        return cache.put(request, copy).then(function () { return trimCache(cache); });
                    });
                }
                return response;
            });
        })
    );
});
