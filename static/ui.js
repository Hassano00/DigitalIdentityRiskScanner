(function () {
    "use strict";

    function bodyText(name, fallback) {
        var value = document.body ? document.body.getAttribute(name) : "";
        return value || fallback;
    }

    var bar = document.querySelector("header");
    var button = document.createElement("button");
    button.type = "button";
    button.className = "scroll-jump";
    document.body.appendChild(button);
    var last = window.scrollY;
    var scrollTopText = bodyText("data-i18n-scroll-top", "Scroll to top");
    var scrollBottomText = bodyText("data-i18n-scroll-bottom", "Scroll to bottom");

    function update() {
        var y = window.scrollY;
        var room = document.documentElement.scrollHeight - window.innerHeight;
        var atEnd = y > room - 80;
        if (bar) { bar.classList.toggle("bar-hidden", y > last && y > 120); }
        button.hidden = room < 300;
        button.textContent = atEnd ? "↑" : "↓";
        button.setAttribute("aria-label", atEnd ? scrollTopText : scrollBottomText);
        last = y;
    }

    button.addEventListener("click", function () {
        var top = button.textContent === "↑" ? 0 : document.documentElement.scrollHeight;
        window.scrollTo({ top: top, behavior: "smooth" });
    });
    window.addEventListener("scroll", update, { passive: true });
    window.addEventListener("resize", update);
    document.addEventListener("toggle", update, true);
    update();

    // CSP-safe replacement for inline onsubmit="return confirm(...)".
    document.addEventListener("submit", function (event) {
        var form = event.target;
        if (!form || typeof form.getAttribute !== "function") { return; }
        var message = form.getAttribute("data-confirm");
        if (!message) { return; }
        if (!window.confirm(message)) {
            event.preventDefault();
            event.stopImmediatePropagation();
        }
    }, true);

    // Progressive Web App: cache only public static assets (see /sw.js).
    if ("serviceWorker" in navigator) {
        window.addEventListener("load", function () {
            navigator.serviceWorker.register("/sw.js").catch(function () {
                /* the app still works normally without offline caching */
            });
        });
    }
})();
