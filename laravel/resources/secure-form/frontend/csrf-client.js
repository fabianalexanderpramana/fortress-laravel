/**
 * CSRF Signed Double-Submit Cookie
 */
(function (global) {
  let DEFAULT_ENDPOINT = "";
  const DEFAULT_COOKIE_NAME = "csrf_cookie";

  function readCookie(name) {
    const match = document.cookie.match(
      new RegExp(
        "(?:^|; )" + name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "=([^;]*)",
      ),
    );
    return match ? decodeURIComponent(match[1]) : "";
  }

  function buildTokenUrl(endpoint) {
    const params = new URLSearchParams();
    params.set("get_token", "1");
    return `${endpoint}?${params.toString()}`;
  }

  function buildValidateSetupUrl(endpoint, signedToken) {
    const params = new URLSearchParams();
    params.set("validate_setup", "1");
    params.set("signed_token", signedToken);
    return `${endpoint}?${params.toString()}`;
  }

  function assertCookieMatchesSignedToken(signedToken, cookieName) {
    const cookieVal = readCookie(cookieName);
    if (!cookieVal || !signedToken || cookieVal !== signedToken) {
      const err = new Error("csrf_cookie_mismatch");
      err.userMessage =
        "CSRF token does not match the cookie (it may have been altered in a proxy). Reload the page.";
      throw err;
    }
  }

  function validateSetup(endpoint, signedToken) {
    return fetch(buildValidateSetupUrl(endpoint, signedToken), {
      credentials: "include",
    }).then(async (res) => {
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        const err = new Error(data.error || "csrf_setup_invalid");
        err.userMessage =
          "Security token is invalid or not registered on the server. Reload the page (Ctrl+F5).";
        throw err;
      }
      return data;
    });
  }

  function fetchToken(endpoint, cookieName = DEFAULT_COOKIE_NAME) {
    return fetch(buildTokenUrl(endpoint), { credentials: "include" })
      .then(async (res) => {
        const data = await res.json().catch(() => ({}));
        if (!res.ok || !data.signed_token) {
          const err = new Error("csrf_token_failed");
          err.userMessage =
            "Failed to fetch CSRF token. Reload the page (Ctrl+F5).";
          throw err;
        }
        return data;
      })
      .then((data) => {
        const signed = data.signed_token || data.token;
        // validate_setup is authoritative; client cookie read can lag Set-Cookie (e.g. Laravel).
        return validateSetup(endpoint, signed).then(() => data);
      });
  }

  function appendCsrfHiddenInput(form, data) {
    const hidden = document.createElement("input");
    hidden.type = "hidden";
    hidden.name = "csrf_token";
    hidden.value = data.signed_token || data.token;
    form.appendChild(hidden);
  }

  /**
   * When Laravel exposes <meta name="csrf-token">, include _token so
   * Illuminate ValidateCsrfToken passes (Fortress CSRF remains separate).
   */
  function appendLaravelCsrfToken(form) {
    const meta = document.querySelector('meta[name="csrf-token"]');
    if (!meta || !meta.content) {
      return;
    }
    const hidden = document.createElement("input");
    hidden.type = "hidden";
    hidden.name = "_token";
    hidden.value = meta.content;
    form.appendChild(hidden);
  }

  global.SecureFormCsrf = {
    DEFAULT_ENDPOINT,
    DEFAULT_COOKIE_NAME,
    fetchToken,
    appendCsrfHiddenInput,
    appendLaravelCsrfToken,
  };
})(typeof window !== "undefined" ? window : globalThis);
