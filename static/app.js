/* Advanced home-page tools: password check (k-anonymity) and browser fingerprint. */
(function () {
    "use strict";

    var MAX_PASSWORD = 100;
    // Keys matched against the translated strings embedded in the body.
    var PW_NOTE_HTTPS = "Password checking needs HTTPS or localhost, because it uses the browser's built-in SHA-1.";
    var PW_NOTE_UNAVAILABLE = "The breach lookup is unavailable right now, please try again.";
    var PW_NOTE_EMPTY = "Type a password first. It is never sent or saved.";
    var PW_NOTE_CHECKING = "Checking the SHA-1 prefix against the Pwned Passwords range API...";

    function tr(key, values) {
        if (typeof window.DIRS_T === "function") { return window.DIRS_T(key, values); }
        return String(key);
    }

    function sha1Hex(text) {
        if (!window.crypto || !window.crypto.subtle) {
            return Promise.reject(new Error("Web Crypto is not available"));
        }
        var bytes = new TextEncoder().encode(text);
        return window.crypto.subtle.digest("SHA-1", bytes).then(function (buffer) {
            return Array.prototype.map.call(new Uint8Array(buffer), function (b) {
                return b.toString(16).padStart(2, "0");
            }).join("").toUpperCase();
        });
    }

    /* ---------------------------------------------------------- password -- */

    var pwInput = document.getElementById("password-input");
    var pwButton = document.getElementById("password-check");
    var pwFill = document.getElementById("pw-meter-fill");
    var pwMeter = document.querySelector(".pw-meter");
    var pwResult = document.getElementById("password-result");
    var pwCrack = document.getElementById("pw-crack");
    var PW_DEFAULT = pwResult
        ? (pwResult.getAttribute("data-default") || pwResult.textContent || "").trim()
        : "";
    var zxcvbnLoading = null;

    function loadZxcvbn() {
        if (typeof window.zxcvbn === "function") { return Promise.resolve(true); }
        if (zxcvbnLoading) { return zxcvbnLoading; }
        zxcvbnLoading = new Promise(function (resolve) {
            var script = document.createElement("script");
            script.src = "/static/vendor/zxcvbn.js";
            script.async = true;
            script.onload = function () { resolve(typeof window.zxcvbn === "function"); };
            script.onerror = function () { zxcvbnLoading = null; resolve(false); };
            document.head.appendChild(script);
        });
        return zxcvbnLoading;
    }

    function heuristicStrength(password) {
        var score = 0;
        var length = password.length;
        if (length >= 8) { score += 25; } else { score += length * 2; }
        if (length >= 12) { score += 15; }
        if (length >= 16) { score += 10; }
        if (/[a-z]/.test(password) && /[A-Z]/.test(password)) { score += 15; }
        if (/\d/.test(password)) { score += 15; }
        if (/[^A-Za-z0-9]/.test(password)) { score += 20; }
        score = Math.max(0, Math.min(100, score));

        var label = "Very weak";
        var cls = "weak";
        if (score >= 85) { label = "Strong"; cls = "strong"; }
        else if (score >= 65) { label = "Good"; cls = "good"; }
        else if (score >= 40) { label = "Fair"; cls = "fair"; }
        return { score: score, label: label, cls: cls, report: null };
    }

    function strength(password) {
        if (!password) { return { score: 0, label: "", cls: "", report: null }; }
        var info = heuristicStrength(password);
        if (typeof window.zxcvbn === "function") {
            try {
                var report = window.zxcvbn(password);
                var labels = ["Very weak", "Weak", "Fair", "Good", "Strong"];
                var classes = ["weak", "weak", "fair", "good", "strong"];
                var level = Math.max(0, Math.min(4, report.score));
                info = {
                    score: Math.max(level * 25, 6),
                    label: labels[level],
                    cls: classes[level],
                    report: report
                };
            } catch (error) { /* keep the heuristic result */ }
        }
        return info;
    }

    function paintStrength(password) {
        var info = strength(password);
        if (pwFill) {
            pwFill.style.width = (password ? Math.max(info.score, 6) : 0) + "%";
            pwFill.className = "pw-meter-fill" + (password ? " " + info.cls : "");
        }
        if (pwMeter) { pwMeter.setAttribute("aria-valuenow", String(info.score)); }
        paintCrackTime(password, info);
        return info;
    }

    function paintCrackTime(password, info) {
        if (!pwCrack) { return; }
        if (!password) {
            pwCrack.textContent = "";
            return;
        }
        if (typeof window.zxcvbn !== "function" || !info || !info.report) {
            // Lazy-load the large zxcvbn bundle the first time it is needed.
            pwCrack.textContent = tr(password.length >= 12
                ? "Long password: loading the offline crack-time estimate..."
                : "Short password: loading the offline crack-time estimate...");
            loadZxcvbn().then(function (loaded) {
                if (loaded && pwInput && pwInput.value) { paintStrength(pwInput.value); }
            });
            return;
        }
        try {
            var report = info.report;
            var text = tr("Offline crack-time estimate: {time} ({strength}).", {
                time: report.crack_times_display.offline_slow_hashing_1e4_per_second,
                strength: tr(info.label)
            });
            var hints = [];
            if (report.feedback && report.feedback.warning) {
                hints.push(report.feedback.warning);
            }
            if (report.feedback && report.feedback.suggestions && report.feedback.suggestions.length) {
                hints = hints.concat(report.feedback.suggestions.slice(0, 2));
            }
            if (hints.length) {
                var hintText = hints.join(". ").trim();
                if (hintText && !/[.!?]$/.test(hintText)) { hintText += "."; }
                text += " " + hintText;
            }
            pwCrack.textContent = text;
        } catch (error) {
            pwCrack.textContent = "";
        }
    }

    function setResult(text, kind) {
        if (!pwResult) { return; }
        pwResult.textContent = text;
        pwResult.className = "tool-note" + (kind ? " " + kind : "");
    }

    function checkPassword() {
        if (!pwInput) { return; }
        var password = pwInput.value.slice(0, MAX_PASSWORD);
        if (!password) {
            setResult(tr(PW_NOTE_EMPTY), "warn");
            pwInput.focus();
            return;
        }
        var info = paintStrength(password);

        if (pwButton) {
            pwButton.disabled = true;
            pwButton.textContent = tr("Checking...");
        }
        setResult(tr(PW_NOTE_CHECKING));

        sha1Hex(password).then(function (hash) {
            var prefix = hash.slice(0, 5);
            var suffix = hash.slice(5);
            return fetch("/api/password-range/" + prefix, { headers: { "Accept": "text/plain" } })
                .then(function (response) {
                    if (!response.ok) { throw new Error("range request failed"); }
                    return response.text();
                })
                .then(function (body) {
                    var count = 0;
                    String(body || "").split("\n").forEach(function (line) {
                        var parts = line.trim().split(":");
                        if (parts.length === 2 && parts[0].toUpperCase() === suffix) {
                            count = parseInt(parts[1], 10) || 0;
                        }
                    });
                    var latest = strength(password);
                    var strengthLabel = tr(latest.label);
                    if (count > 0) {
                        setResult(tr(
                            count === 1
                                ? "This password appears {count} time in public breaches ({strength} strength). Do not use it anywhere."
                                : "This password appears {count} times in public breaches ({strength} strength). Do not use it anywhere.",
                            { count: count.toLocaleString(), strength: strengthLabel }
                        ), "warn");
                    } else {
                        setResult(tr(
                            "Not found in the Pwned Passwords database ({strength} strength). Use a unique password for every account.",
                            { strength: strengthLabel }
                        ), "ok");
                    }
                });
        }).catch(function (error) {
            if (error && error.message === "Web Crypto is not available") {
                setResult(tr(PW_NOTE_HTTPS), "warn");
            } else {
                setResult(tr("Strength: {strength}.", { strength: tr(info.label) }) + " " +
                          tr(PW_NOTE_UNAVAILABLE), "warn");
            }
        }).finally(function () {
            if (pwButton) {
                pwButton.disabled = false;
                pwButton.textContent = tr("Check");
            }
        });
    }

    if (pwInput && pwButton) {
        pwInput.setAttribute("maxlength", String(MAX_PASSWORD));
        pwInput.addEventListener("focus", function () { loadZxcvbn(); });
        pwInput.addEventListener("input", function () {
            if (pwInput.value.length > MAX_PASSWORD) {
                pwInput.value = pwInput.value.slice(0, MAX_PASSWORD);
            }
            // Paint heuristic strength immediately so typing never waits on the
            // lazy bundle; once zxcvbn has loaded it takes over the meter.
            paintStrength(pwInput.value);
            if (pwResult && pwResult.textContent.trim() !== PW_DEFAULT) {
                setResult(PW_DEFAULT);
                if (pwResult) { pwResult.className = "tool-note"; }
            }
        });
        pwInput.addEventListener("keydown", function (event) {
            if (event.key === "Enter") {
                event.preventDefault();
                checkPassword();
            }
        });
        pwButton.addEventListener("click", checkPassword);
    }

    /* -------------------------------------------------------- fingerprint -- */

    var fpButton = document.getElementById("fingerprint-scan");
    var fpTable = document.getElementById("fingerprint-table");

    function platformName() {
        try {
            if (navigator.userAgentData && navigator.userAgentData.platform) {
                return tr(navigator.userAgentData.platform);
            }
        } catch (error) { /* ignore */ }
        var ua = navigator.userAgent || "";
        if (/Windows/i.test(ua)) { return tr("Windows"); }
        if (/Android/i.test(ua)) { return tr("Android"); }
        if (/iPhone|iPad|iPod/i.test(ua)) { return tr("iOS"); }
        if (/CrOS/i.test(ua)) { return tr("ChromeOS"); }
        if (/Mac OS X|Macintosh/i.test(ua)) { return tr("macOS"); }
        if (/Linux/i.test(ua)) { return tr("Linux"); }
        return tr("Unavailable");
    }

    function gpuName() {
        try {
            var canvas = document.createElement("canvas");
            var gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
            if (!gl) { return tr("Unavailable"); }
            var info = gl.getExtension("WEBGL_debug_renderer_info");
            if (info) {
                return gl.getParameter(info.UNMASKED_RENDERER_WEBGL) ||
                       gl.getParameter(info.UNMASKED_VENDOR_WEBGL) || tr("Unavailable");
            }
            return gl.getParameter(gl.RENDERER) || tr("Unavailable");
        } catch (error) {
            return tr("Unavailable");
        }
    }

    function canvasHash() {
        try {
            var canvas = document.createElement("canvas");
            canvas.width = 280;
            canvas.height = 80;
            var ctx = canvas.getContext("2d");
            if (!ctx) { return Promise.resolve(tr("Unavailable")); }
            var gradient = ctx.createLinearGradient(0, 0, 280, 80);
            gradient.addColorStop(0, "#0a84ff");
            gradient.addColorStop(1, "#22c55e");
            ctx.fillStyle = gradient;
            ctx.fillRect(0, 0, 280, 80);
            ctx.font = "20px Arial";
            ctx.fillStyle = "rgba(255,255,255,0.8)";
            ctx.fillText("Digital Identity Scanner", 12, 34);
            ctx.strokeStyle = "rgba(255,255,255,0.5)";
            ctx.beginPath();
            ctx.arc(230, 40, 26, 0, Math.PI * 2);
            ctx.stroke();
            return sha1Hex(canvas.toDataURL());
        } catch (error) {
            return Promise.resolve(tr("Unavailable"));
        }
    }

    function setText(id, value) {
        var element = document.getElementById(id);
        if (element) { element.textContent = value || tr("Unavailable"); }
    }

    function scanFingerprint() {
        if (!fpTable || !fpButton) { return; }
        fpTable.hidden = false;
        fpButton.disabled = true;
        fpButton.textContent = tr("Scanning...");

        var parts = {
            browser: navigator.userAgent || tr("Unavailable"),
            platform: platformName(),
            languages: (navigator.languages && navigator.languages.length)
                ? navigator.languages.join(", ") : (navigator.language || tr("Unavailable")),
            timezone: (function () {
                try { return Intl.DateTimeFormat().resolvedOptions().timeZone || tr("Unavailable"); }
                catch (error) { return tr("Unavailable"); }
            })(),
            screen: screen.width + "x" + screen.height + " (window " +
                    window.innerWidth + "x" + window.innerHeight + ", " +
                    (window.devicePixelRatio || 1) + "x)",
            cores: navigator.hardwareConcurrency ? String(navigator.hardwareConcurrency) : tr("Unavailable"),
            gpu: gpuName()
        };

        setText("fp-browser", parts.browser);
        setText("fp-platform", parts.platform);
        setText("fp-languages", parts.languages);
        setText("fp-timezone", parts.timezone);
        setText("fp-screen", parts.screen);
        setText("fp-cores", parts.cores);
        setText("fp-gpu", parts.gpu);
        setText("fp-canvas", tr("Computing..."));
        setText("fp-id", tr("Computing..."));
        setText("fp-ip", tr("Loading..."));
        setText("fp-location", tr("Loading..."));

        var canvasPromise = canvasHash();
        var ipPromise = fetch("/api/my-ip", { headers: { "Accept": "application/json" } })
            .then(function (response) { return response.ok ? response.json() : null; })
            .catch(function () { return null; });

        Promise.all([canvasPromise, ipPromise]).then(function (values) {
            var cHash = values[0] || tr("Unavailable");
            var ip = values[1];

            setText("fp-canvas", cHash);

            return sha1Hex([
                parts.browser, parts.platform, parts.languages, parts.timezone,
                parts.screen, parts.cores, parts.gpu, cHash
            ].join("|")).then(function (id) {
                setText("fp-id", id.slice(0, 32));
                if (ip && ip.ip) {
                    setText("fp-ip", ip.ip);
                    var where = [ip.city, ip.region, ip.country].filter(Boolean).join(", ");
                    setText("fp-location", where || tr("Unavailable"));
                } else {
                    setText("fp-ip", tr("Unavailable"));
                    setText("fp-location", tr("Unavailable"));
                }
            });
        }).catch(function () {
            setText("fp-canvas", tr("Unavailable"));
            setText("fp-id", tr("Unavailable"));
            setText("fp-ip", tr("Unavailable"));
            setText("fp-location", tr("Unavailable"));
        }).finally(function () {
            fpButton.disabled = false;
            fpButton.textContent = tr("Scan my browser");
        });
    }

    if (fpButton) {
        fpButton.addEventListener("click", scanFingerprint);
    }
})();
