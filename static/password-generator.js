/* Local strong-password generator for the results page.
 *
 * Everything happens in the browser with crypto.getRandomValues; the password
 * is never sent to the server, never stored and never logged. The card is only
 * rendered when a scan found leaked or weak passwords. */
(function () {
    "use strict";

    var output = document.getElementById("password-gen-output");
    var generateButton = document.getElementById("password-gen-generate");
    var lengthSelect = document.getElementById("password-gen-length");
    var copyButton = document.getElementById("password-gen-copy");
    var note = document.getElementById("password-gen-note");
    var currentPassword = "";
    if (!output || !generateButton || !lengthSelect) { return; }

    // No 0/O, 1/l/I: the password is meant to be typed by hand as well.
    var LOWER = "abcdefghijkmnopqrstuvwxyz";
    var UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    var DIGITS = "23456789";
    var SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?";
    var ALL = LOWER + UPPER + DIGITS + SYMBOLS;

    function tr(key, values) {
        if (typeof window.DIRS_T === "function") { return window.DIRS_T(key, values); }
        return String(key);
    }

    function secureRandom() {
        if (!window.crypto || typeof window.crypto.getRandomValues !== "function") {
            return null;
        }
        return window.crypto;
    }

    // Unbiased index in [0, max) using rejection sampling over 32 random bits.
    function randomIndex(cryptoApi, max) {
        var range = 4294967296; // 2^32
        var limit = Math.floor(range / max) * max;
        var buffer = new Uint32Array(1);
        var value = limit;
        while (value >= limit) {
            cryptoApi.getRandomValues(buffer);
            value = buffer[0];
        }
        return value % max;
    }

    function pick(cryptoApi, chars) {
        return chars.charAt(randomIndex(cryptoApi, chars.length));
    }

    function shuffle(cryptoApi, chars) {
        for (var i = chars.length - 1; i > 0; i -= 1) {
            var j = randomIndex(cryptoApi, i + 1);
            var swap = chars[i];
            chars[i] = chars[j];
            chars[j] = swap;
        }
        return chars;
    }

    function wantedLength() {
        var size = parseInt(lengthSelect.value, 10);
        if (!isFinite(size)) { size = 16; }
        return Math.max(12, Math.min(24, size));
    }

    function entropyBits(size) {
        return Math.floor(size * Math.log2(ALL.length));
    }

    function generate() {
        var cryptoApi = secureRandom();
        var size = wantedLength();
        if (!cryptoApi) {
            currentPassword = "";
            output.textContent = tr("Unavailable");
            if (copyButton) { copyButton.hidden = true; }
            if (note) { note.textContent = ""; }
            return;
        }
        var chars = [pick(cryptoApi, LOWER), pick(cryptoApi, UPPER),
                     pick(cryptoApi, DIGITS), pick(cryptoApi, SYMBOLS)];
        while (chars.length < size) { chars.push(pick(cryptoApi, ALL)); }
        var password = shuffle(cryptoApi, chars).join("");
        currentPassword = password;
        output.textContent = password;
        output.classList.add("has-value");
        if (copyButton) { copyButton.hidden = false; }
        if (note) {
            note.textContent = tr(
                "About {bits} bits of entropy. Generated locally; it never leaves this device.",
                { bits: entropyBits(size) }
            );
        }
    }

    function copyFailed() {
        if (note) {
            note.textContent = tr("Could not copy. Select the password and copy it manually.");
        }
    }

    function copyPassword() {
        var password = currentPassword;
        if (!password) { return; }
        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
            navigator.clipboard.writeText(password).then(function () {
                if (!copyButton) { return; }
                copyButton.textContent = tr("Copied");
                window.setTimeout(function () {
                    if (copyButton) { copyButton.textContent = tr("Copy"); }
                }, 1600);
            }, copyFailed);
        } else {
            copyFailed();
        }
    }

    generateButton.addEventListener("click", generate);
    if (lengthSelect) { lengthSelect.addEventListener("change", generate); }
    if (copyButton) { copyButton.addEventListener("click", copyPassword); }
    generate();
})();
