/* Identity graph for username scans. */
/* Reads the scan data the server embeds as inert JSON (no inline script needed). */
var SCAN_DATA = (function () {
    "use strict";
    var el = document.getElementById("scan-data");
    if (!el) { return {}; }
    try { return JSON.parse(el.textContent || "{}"); } catch (e) { return {}; }
})();
(function () {
    "use strict";
    var svg = document.getElementById("identity-graph");
    if (!svg) { return; }
    function T(key, values) {
        if (typeof window.DIRS_T === "function") { return window.DIRS_T(key, values); }
        return String(key);
    }
    var profiles = SCAN_DATA.profiles || [];
    var groups = SCAN_DATA.groups || [];
    var identifier = SCAN_DATA.identifier || "";
    var W = 760, H = 440, cx = W / 2, cy = H / 2;
    var NS = "http://www.w3.org/2000/svg";
    svg.setAttribute("viewBox", "0 0 " + W + " " + H);
    var colors = ["#22c55e", "#f59e0b", "#a855f7", "#ef4444", "#14b8a6"];

    function node(name, attrs, text) {
        var element = document.createElementNS(NS, name);
        Object.keys(attrs || {}).forEach(function (key) {
            element.setAttribute(key, attrs[key]);
        });
        if (text !== undefined) { element.textContent = text; }
        return element;
    }

    var defs = node("defs");
    var glow = node("filter", { id: "graph-glow", x: "-60%", y: "-60%", width: "220%", height: "220%" });
    glow.appendChild(node("feGaussianBlur", { stdDeviation: "4", result: "blur" }));
    var merge = node("feMerge");
    merge.appendChild(node("feMergeNode", { in: "blur" }));
    merge.appendChild(node("feMergeNode", { in: "SourceGraphic" }));
    glow.appendChild(merge);
    defs.appendChild(glow);
    svg.appendChild(defs);

    var count = profiles.length;
    var radius = Math.min(175, 95 + count * 8);
    var groupColor = {};
    groups.forEach(function (group, index) {
        group.sites.forEach(function (site) { groupColor[site] = colors[index % colors.length]; });
    });

    profiles.forEach(function (profile, index) {
        var angle = (2 * Math.PI * index / count) - Math.PI / 2;
        var x = cx + Math.cos(angle) * radius;
        var y = cy + Math.sin(angle) * radius * 0.78;
        var color = groupColor[profile.site] || "#22b8f0";

        svg.appendChild(node("line", {
            x1: cx, y1: cy, x2: x, y2: y,
            stroke: color, "stroke-opacity": ".32", "stroke-width": "1.4"
        }));

        var link = node("a", { href: profile.url, target: "_blank", rel: "noopener noreferrer" });
        link.appendChild(node("circle", {
            cx: x, cy: y, r: 25, fill: "#0c1a33", stroke: color, "stroke-width": "2.4",
            filter: "url(#graph-glow)"
        }));

        if (profile.avatar) {
            var clipId = "avatar-clip-" + index;
            var clip = node("clipPath", { id: clipId });
            clip.appendChild(node("circle", { cx: x, cy: y, r: 20 }));
            defs.appendChild(clip);
            link.appendChild(node("image", {
                href: profile.avatar, x: x - 20, y: y - 20, width: 40, height: 40,
                "clip-path": "url(#" + clipId + ")", preserveAspectRatio: "xMidYMid slice"
            }));
        } else {
            link.appendChild(node("text", {
                x: x, y: y + 5, "text-anchor": "middle", fill: color,
                "font-size": "15", "font-weight": "700"
            }, (profile.site[0] || "?").toUpperCase()));
        }

        link.appendChild(node("text", {
            x: x, y: y + 42, "text-anchor": "middle", fill: "#dbe8f7", "font-size": "11.5"
        }, profile.site));
        svg.appendChild(link);
    });

    svg.appendChild(node("circle", {
        cx: cx, cy: cy, r: 56, fill: "#0a2547", stroke: "#22b8f0",
        "stroke-width": "3", filter: "url(#graph-glow)"
    }));
    svg.appendChild(node("text", {
        x: cx, y: cy - 4, "text-anchor": "middle", fill: "#ffffff",
        "font-size": "13", "font-weight": "700"
    }, identifier.length > 14 ? identifier.slice(0, 13) + "…" : identifier));
    svg.appendChild(node("text", {
        x: cx, y: cy + 17, "text-anchor": "middle", fill: "#a9bdd6", "font-size": "10.5"
    }, T("username")));
})();
