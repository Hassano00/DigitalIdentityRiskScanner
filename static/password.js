document.querySelectorAll('input[type="password"]').forEach(function (input) {
    var wrap = document.createElement("span");
    wrap.className = "pw-wrap";
    input.parentNode.insertBefore(wrap, input);
    wrap.appendChild(input);

    var body = document.body;
    var showText = (body && body.getAttribute("data-i18n-show-password")) || "Show password";
    var hideText = (body && body.getAttribute("data-i18n-hide-password")) || "Hide password";

    var eye = document.createElement("button");
    eye.type = "button";
    eye.className = "pw-eye";
    eye.textContent = "👁";
    eye.setAttribute("aria-label", showText);
    eye.setAttribute("aria-pressed", "false");
    eye.addEventListener("click", function () {
        var show = input.type === "password";
        input.type = show ? "text" : "password";
        eye.textContent = show ? "🙈" : "👁";
        eye.setAttribute("aria-label", show ? hideText : showText);
        eye.setAttribute("aria-pressed", String(show));
    });
    wrap.appendChild(eye);
});
