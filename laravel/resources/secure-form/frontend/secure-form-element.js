/**
 * Web Component: secure-form element — FORTRESS form module.
 */
(function (global) {
  /** Attributes consumed by the element itself — not copied to the generated <form>. */
  const RESERVED_ATTRS = new Set([
    "action",
    "method",
    "csrf-endpoint",
    "csrf-cookie-name",
    "injection-guard",
    "injection-max-length",
    "reload-required",
    "reload-message",
    "injection-blocked",
    "injection-message",
  ]);

  class SecureForm extends HTMLElement {
    connectedCallback() {
      // Custom elements default to display:inline; block avoids layout jump before hydration.
      if (!this.style.display) {
        this.style.display = "block";
      }

      const csrf = global.SecureFormCsrf;
      const injection = global.SecureFormInjection;
      const integrity = global.SecureFormIntegrity;

      if (!csrf || !injection || !integrity) {
        console.error(
          "secure-form: CSRF, injection, or integrity module not loaded yet.",
        );
        return;
      }

      const action = this.getAttribute("action") || "";
      const method = this.getAttribute("method") || "POST";
      const csrfEndpoint = (
        this.getAttribute("csrf-endpoint") ||
        csrf.DEFAULT_ENDPOINT ||
        ""
      ).trim();
      const csrfCookieName =
        this.getAttribute("csrf-cookie-name") ||
        csrf.DEFAULT_COOKIE_NAME ||
        "csrf_cookie";

      if (!csrfEndpoint) {
        console.error(
          "secure-form: csrf-endpoint is unknown. Ensure secure-form.js is loaded with a valid src URL.",
        );
        return;
      }

      csrf
        .fetchToken(csrfEndpoint, csrfCookieName)
        .then((data) => {
          const form = document.createElement("form");
          form.action = action;
          form.method = method;
          for (const attr of this.attributes) {
            if (RESERVED_ATTRS.has(attr.name)) {
              continue;
            }
            form.setAttribute(attr.name, attr.value);
          }

          while (this.firstChild) {
            form.appendChild(this.firstChild);
          }

          injection.prepareForm(form, this);
          const signedToken = data.signed_token || data.token;
          csrf.appendCsrfHiddenInput(form, data);
          if (typeof csrf.appendLaravelCsrfToken === "function") {
            csrf.appendLaravelCsrfToken(form);
          }
          integrity.attachIntegrityGuard(
            form,
            csrfEndpoint,
            signedToken,
            injection,
          );

          if (this.hasAttribute("reload-required")) {
            const reloadMsg =
              this.getAttribute("reload-message") ||
              "The form could not be verified. Reload the page and try again.";
            integrity.lockFormUntilReload(form, reloadMsg);
          } else if (this.hasAttribute("injection-blocked")) {
            const injectionMsg =
              this.getAttribute("injection-message") ||
              "Input contains a blocked pattern. Fix the field and submit again.";
            integrity.showFormError(form, injectionMsg);
          }

          this.replaceWith(form);
        })
        .catch((err) => {
          console.error("secure-form: failed to obtain CSRF token", err);
          const msg =
            err.userMessage ||
            "Failed to load security token. Reload the page (Ctrl+F5).";
          this.innerHTML = `<p role="alert" style="color:#b71c1c;">${msg}</p>`;
        });
    }
  }

  if (!customElements.get("secure-form")) {
    customElements.define("secure-form", SecureForm);
  }
})(typeof window !== "undefined" ? window : globalThis);
