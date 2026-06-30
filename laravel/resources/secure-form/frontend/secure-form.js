/**
 * Secure Form (FORTRESS) — include this script on pages that use <secure-form>.
 * Loads: injection-guard.js → csrf-client.js → integrity-client.js → secure-form-element.js
 */
(function (global) {
  if (window.SecureFormPlugin?.loaded) return;

  const entry = document.currentScript;
  if (!entry || !entry.src) {
    console.error("secure-form: cannot resolve plugin path (script src missing).");
    return;
  }

  const baseUrl = entry.src.replace(/[^/]+$/, "");
  const defaultVerifyEndpoint = new URL("../backend/verify.php", baseUrl).href;
  const modules = [
    "injection-guard.js",
    "csrf-client.js",
    "integrity-client.js",
    "secure-form-element.js",
  ];

  window.SecureFormPlugin = { loaded: false, defaultVerifyEndpoint };

  function loadModule(index) {
    if (index >= modules.length) {
      window.SecureFormPlugin.loaded = true;
      document.dispatchEvent(new CustomEvent("secure-form:ready"));
      return;
    }

    const script = document.createElement("script");
    script.src = baseUrl + modules[index];
    script.async = false;
    script.onload = () => {
      if (modules[index] === "csrf-client.js" && global.SecureFormCsrf) {
        global.SecureFormCsrf.DEFAULT_ENDPOINT = defaultVerifyEndpoint;
      }
      loadModule(index + 1);
    };
    script.onerror = () => {
      console.error("secure-form: failed to load", modules[index]);
    };
    document.head.appendChild(script);
  }

  loadModule(0);
})(typeof window !== "undefined" ? window : globalThis);
