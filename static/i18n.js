/* Tiny localization helper for the static scripts.
 * The server embeds the translated strings as inert JSON in the body's
 * data-i18n attribute (see templates/_body_i18n.html); nothing executable is
 * inlined, so the strict CSP stays intact. */
(function () {
    "use strict";

    var dictionary = {};
    try {
        var raw = document.body ? document.body.getAttribute("data-i18n") : "";
        if (raw) { dictionary = JSON.parse(raw) || {}; }
    } catch (error) {
        dictionary = {};
    }

    function t(key, values) {
        var text = Object.prototype.hasOwnProperty.call(dictionary, key)
            ? String(dictionary[key])
            : String(key);
        if (values) {
            text = text.replace(/\{(\w+)\}/g, function (match, name) {
                return Object.prototype.hasOwnProperty.call(values, name)
                    ? String(values[name])
                    : match;
            });
        }
        return text;
    }

    window.DIRS_T = t;
})();
