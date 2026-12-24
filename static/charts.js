/* Result charts (breaches by year, data types, industries, radar). */
/* Reads the scan data the server embeds as inert JSON (no inline script needed). */
var SCAN_DATA = (function () {
    "use strict";
    var el = document.getElementById("scan-data");
    if (!el) { return {}; }
    try { return JSON.parse(el.textContent || "{}"); } catch (e) { return {}; }
})();
(function () {
    "use strict";
    if (typeof Chart === "undefined") { return; }
    function T(key, values) {
        if (typeof window.DIRS_T === "function") { return window.DIRS_T(key, values); }
        return String(key);
    }
    Chart.defaults.color = "#a9bdd6";
    Chart.defaults.borderColor = "rgba(29, 58, 99, .55)";
    Chart.defaults.font.family = "'Segoe UI', Arial, sans-serif";
    var palette = ["#22b8f0", "#22c55e", "#a855f7", "#f59e0b", "#ef4444",
                   "#14b8a6", "#eab308", "#6366f1", "#f97316", "#84cc16"];

    var analytics = SCAN_DATA.analytics || {};
    var radar = SCAN_DATA.radar || [];

    function bar(id, labels, values, label, horizontal) {
        var canvas = document.getElementById(id);
        if (!canvas) { return; }
        new Chart(canvas, {
            type: "bar",
            data: { labels: labels, datasets: [{
                label: label, data: values, backgroundColor: palette[0] + "cc",
                borderColor: palette[0], borderWidth: 1, borderRadius: 5
            }]},
            options: {
                indexAxis: horizontal ? "y" : "x",
                responsive: true, maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { color: "rgba(29,58,99,.35)" }, ticks: { precision: 0 } },
                    y: { grid: { color: "rgba(29,58,99,.35)" }, ticks: { precision: 0 } }
                }
            }
        });
    }

    function doughnut(id, labels, values) {
        var canvas = document.getElementById(id);
        if (!canvas) { return; }
        new Chart(canvas, {
            type: "doughnut",
            data: { labels: labels, datasets: [{
                data: values, backgroundColor: palette, borderColor: "#0c1a33", borderWidth: 2
            }]},
            options: {
                responsive: true, maintainAspectRatio: false, cutout: "58%",
                plugins: { legend: { position: "bottom", labels: { boxWidth: 12, padding: 12 } } }
            }
        });
    }

    if (analytics.timeline && analytics.timeline.length) {
        var years = analytics.timeline.filter(function (t) { return t.count > 0; });
        if (years.length) {
            bar("chart-timeline", years.map(function (t) { return t.year; }),
                years.map(function (t) { return t.count; }), T("Breaches"));
        }
    }
    if (analytics.exposed_data && analytics.exposed_data.length) {
        var exposed = analytics.exposed_data.slice(0, 9);
        doughnut("chart-exposed", exposed.map(function (t) { return T(t.name); }),
                 exposed.map(function (t) { return t.value; }));
    }
    if (analytics.industries && analytics.industries.length) {
        var industries = analytics.industries.slice(0, 10);
        bar("chart-industries", industries.map(function (t) { return T(t.name); }),
            industries.map(function (t) { return t.value; }), T("Breaches"), true);
    }
    if (analytics.password_strength) {
        var strength = analytics.password_strength;
        var keys = Object.keys(strength);
        doughnut("chart-strength", keys.map(function (k) { return T(k); }),
                 keys.map(function (k) { return strength[k]; }));
    }
    if (radar.length) {
        new Chart(document.getElementById("chart-radar"), {
            type: "radar",
            data: {
                labels: radar.map(function (r) {
                    return r.assessed === false ? T(r.label) + " (?)" : T(r.label);
                }),
                datasets: [{
                    label: T("Risk"), data: radar.map(function (r) { return r.value; }),
                    backgroundColor: "rgba(34, 184, 240, .18)",
                    borderColor: "#22b8f0",
                    pointBackgroundColor: radar.map(function (r) {
                        return r.assessed === false ? "rgba(169, 189, 214, .35)" : "#22b8f0";
                    }),
                    pointBorderColor: radar.map(function (r) {
                        return r.assessed === false ? "#6b7f99" : "#22b8f0";
                    }),
                    borderWidth: 2
                }]
            },
            options: {
                responsive: true, maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: { r: {
                    min: 0, max: 100,
                    grid: { color: "rgba(29,58,99,.55)" },
                    angleLines: { color: "rgba(29,58,99,.55)" },
                    pointLabels: { color: "#dbe8f7", font: { size: 12 } },
                    ticks: { backdropColor: "transparent", stepSize: 25 }
                }}
            }
        });
    }
})();
