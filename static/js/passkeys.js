// Passkeys (WebAuthn) in the browser.
//   <button data-passkey="login" data-options-url="..." data-url="..." data-next="...">
//   <button data-passkey="register" data-options-url="..." data-url="...">
//   <div data-passkey-status></div>   shows progress / errors
(function () {
    "use strict";

    var buttons = document.querySelectorAll("[data-passkey]");
    if (!buttons.length) {
        return;
    }
    if (!window.PublicKeyCredential) {
        buttons.forEach(function (el) { el.hidden = true; });
        return;
    }

    function b64urlToBuffer(value) {
        var base64 = value.replace(/-/g, "+").replace(/_/g, "/");
        var padded = base64 + "===".slice((base64.length + 3) % 4);
        var binary = atob(padded);
        var bytes = new Uint8Array(binary.length);
        for (var i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes.buffer;
    }

    function bufferToB64url(buffer) {
        var bytes = new Uint8Array(buffer);
        var binary = "";
        for (var i = 0; i < bytes.length; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    }

    function csrfToken() {
        var match = document.cookie.match(/(?:^|;\s*)csrftoken=([^;]+)/);
        if (match) {
            return decodeURIComponent(match[1]);
        }
        var input = document.querySelector("[name=csrfmiddlewaretoken]");
        return input ? input.value : "";
    }

    function post(url, body) {
        return fetch(url, {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken() },
            body: JSON.stringify(body || {})
        }).then(function (response) {
            return response.json().catch(function () { return {}; }).then(function (data) {
                if (!response.ok) {
                    throw new Error(data.detail || "Something went wrong. Please try again.");
                }
                return data;
            });
        });
    }

    function creationOptions(options) {
        options.challenge = b64urlToBuffer(options.challenge);
        options.user.id = b64urlToBuffer(options.user.id);
        (options.excludeCredentials || []).forEach(function (c) { c.id = b64urlToBuffer(c.id); });
        return options;
    }

    function requestOptions(options) {
        options.challenge = b64urlToBuffer(options.challenge);
        (options.allowCredentials || []).forEach(function (c) { c.id = b64urlToBuffer(c.id); });
        return options;
    }

    function credentialToJSON(credential) {
        var r = credential.response;
        var json = {
            id: credential.id,
            rawId: bufferToB64url(credential.rawId),
            type: credential.type,
            authenticatorAttachment: credential.authenticatorAttachment || null,
            clientExtensionResults: credential.getClientExtensionResults(),
            response: { clientDataJSON: bufferToB64url(r.clientDataJSON) }
        };
        if (r.attestationObject) {
            json.response.attestationObject = bufferToB64url(r.attestationObject);
            json.response.transports = r.getTransports ? r.getTransports() : [];
        } else {
            json.response.authenticatorData = bufferToB64url(r.authenticatorData);
            json.response.signature = bufferToB64url(r.signature);
            json.response.userHandle = r.userHandle ? bufferToB64url(r.userHandle) : null;
        }
        return json;
    }

    function setStatus(message, isError) {
        var status = document.querySelector("[data-passkey-status]");
        if (status) {
            status.textContent = message;
            status.className = "small mt-2 " + (isError ? "text-danger" : "text-muted");
        }
    }

    function friendly(error) {
        if (error && error.name === "NotAllowedError") {
            return "Cancelled, or no passkey for this site on this device.";
        }
        return (error && error.message) || "Something went wrong. Please try again.";
    }

    function signIn(button) {
        setStatus("Waiting for your device…");
        return post(button.dataset.optionsUrl).then(function (data) {
            return navigator.credentials.get({ publicKey: requestOptions(data.options) }).then(function (credential) {
                return post(button.dataset.url, {
                    credential: credentialToJSON(credential),
                    token: data.token,
                    next: button.dataset.next || ""
                });
            });
        }).then(function (result) {
            window.location.assign(result.redirect);
        });
    }

    function register(button) {
        var nameInput = document.querySelector("[data-passkey-name]");
        setStatus("Follow the prompt on your device…");
        return post(button.dataset.optionsUrl).then(function (data) {
            return navigator.credentials.create({ publicKey: creationOptions(data.options) }).then(function (credential) {
                return post(button.dataset.url, {
                    credential: credentialToJSON(credential),
                    token: data.token,
                    name: nameInput ? nameInput.value : ""
                });
            });
        }).then(function () {
            window.location.reload();
        });
    }

    buttons.forEach(function (button) {
        button.addEventListener("click", function (event) {
            event.preventDefault();
            button.disabled = true;
            var action = button.dataset.passkey === "register" ? register : signIn;
            action(button).catch(function (error) {
                setStatus(friendly(error), true);
                button.disabled = false;
            });
        });
    });
})();
