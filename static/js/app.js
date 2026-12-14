// All page behaviour lives here (no inline scripts or onclick= handlers),
// so the Content Security Policy can forbid inline JavaScript entirely.
(function () {
    "use strict";

    // Give Django's default form widgets Bootstrap classes.
    document.querySelectorAll("form input:not([type=checkbox]):not([type=hidden]), form select")
        .forEach(function (el) { el.classList.add("form-control"); });

    // <form data-confirm="Are you sure?"> asks before submitting.
    document.querySelectorAll("form[data-confirm]").forEach(function (form) {
        form.addEventListener("submit", function (event) {
            if (!window.confirm(form.dataset.confirm)) {
                event.preventDefault();
            }
        });
    });
})();
