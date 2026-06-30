/**
 * Form integrity (parameter tampering) — server HMAC over field values before submit (FORTRESS Secure Form).
 */
(function (global) {
  const INTEGRITY_FIELD = "sf_form_integrity";
  const EXCLUDED_NAMES = new Set([
    "csrf_token",
    "_token",
    "sf_field_schema",
    INTEGRITY_FIELD,
  ]);

  function collectFormFields(form) {
    const fields = {};
    form
      .querySelectorAll(
        "input[name]:not([type=submit]):not([type=button]):not([type=image]):not([type=reset]), textarea[name], select[name]",
      )
      .forEach((el) => {
        const name = el.getAttribute("name");
        if (!name || EXCLUDED_NAMES.has(name)) return;

        const tag = el.tagName.toLowerCase();
        if (tag === "select") {
          fields[name] = el.value;
          return;
        }
        if (el.type === "checkbox") {
          if (!el.checked) return;
          fields[name] = el.value || "on";
          return;
        }
        if (el.type === "radio") {
          if (!el.checked) return;
          fields[name] = el.value;
          return;
        }
        fields[name] = el.value;
      });
    return fields;
  }

  const RELOAD_REQUIRED_CODES = new Set([
    "csrf_invalid",
    "integrity_invalid",
    "integrity_mismatch",
    "integrity_sign_failed",
    "session_integrity_invalid",
  ]);

  function userMessageForError(code) {
    if (code === "csrf_invalid") {
      return "CSRF token is invalid (it may have been altered in a proxy). Reload the page.";
    }
    if (
      code === "integrity_invalid" ||
      code === "integrity_mismatch" ||
      code === "session_integrity_invalid"
    ) {
      return "Form integrity is invalid (fields may have been changed after signing). Reload the page.";
    }
    return "Failed to sign the form. Reload the page and try again.";
  }

  function signFields(endpoint, csrfSignedToken, fields) {
    const body = new URLSearchParams();
    body.set("csrf_token", csrfSignedToken);
    body.set("fields", JSON.stringify(fields));

    const url = endpoint.includes("?")
      ? `${endpoint}&sign_integrity=1`
      : `${endpoint}?sign_integrity=1`;

    return fetch(url, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: body.toString(),
    }).then(async (res) => {
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.integrity) {
        const code = data.error || "integrity_sign_failed";
        const err = new Error(code);
        err.userMessage = userMessageForError(code);
        err.requiresReload = RELOAD_REQUIRED_CODES.has(code);
        throw err;
      }
      return data.integrity;
    });
  }

  function showFormError(form, message) {
    let box = form.querySelector(".sf-form-error");
    if (!box) {
      box = document.createElement("div");
      box.className = "sf-form-error";
      box.setAttribute("role", "alert");
      box.style.cssText =
        "margin:0.75rem 0;padding:0.75rem 1rem;background:#fde8e8;border:1px solid #e57373;color:#b71c1c;border-radius:4px;font-size:0.9rem;";
      form.prepend(box);
    }
    box.textContent = message;
  }

  function lockFormUntilReload(form, message) {
    showFormError(form, message);
    if (form.dataset.sfFormLocked === "1") {
      return;
    }
    form.dataset.sfFormLocked = "1";
    form.setAttribute("aria-disabled", "true");
    form.querySelectorAll("input, textarea, select, button").forEach((el) => {
      el.disabled = true;
    });
  }

  function attachIntegrityGuard(form, endpoint, csrfSignedToken, injection) {
    if (form.dataset.sfIntegrityBound === "1") return;
    form.dataset.sfIntegrityBound = "1";

    form.addEventListener("submit", (ev) => {
      if (form.dataset.sfFormLocked === "1") {
        ev.preventDefault();
        return;
      }

      if (form.dataset.sfIntegrityBypass === "1") {
        delete form.dataset.sfIntegrityBypass;
        return;
      }

      ev.preventDefault();

      const schemaEl = form.querySelector('input[name="sf_field_schema"]');
      let schema = {};
      if (schemaEl && schemaEl.value) {
        try {
          schema = JSON.parse(schemaEl.value);
        } catch (_e) {
          schema = {};
        }
      }

      if (injection?.validateFormFields) {
        const errors = injection.validateFormFields(form, schema);
        if (errors.length) {
          const first = errors[0];
          const target = form.querySelector(
            `[name="${CSS.escape(first.name)}"]`,
          );
          if (target) target.reportValidity();
          return;
        }
      } else if (!form.checkValidity()) {
        return;
      }

      const fields = collectFormFields(form);
      const sortedKeys = Object.keys(fields).sort();
      const normalized = {};
      sortedKeys.forEach((key) => {
        normalized[key] = fields[key];
      });

      signFields(endpoint, csrfSignedToken, normalized)
        .then((integrity) => {
          let hidden = form.querySelector(`input[name="${INTEGRITY_FIELD}"]`);
          if (!hidden) {
            hidden = document.createElement("input");
            hidden.type = "hidden";
            hidden.name = INTEGRITY_FIELD;
            form.appendChild(hidden);
          }
          hidden.value = integrity;
          form.dataset.sfIntegrityBypass = "1";
          form.requestSubmit();
        })
        .catch((err) => {
          console.error("secure-form: form integrity signing failed", err);
          const msg =
            err.userMessage ||
            "Security token is invalid. Reload the page (Ctrl+F5).";
          if (err.requiresReload !== false) {
            lockFormUntilReload(form, msg);
            return;
          }
          showFormError(form, msg);
        });
    });
  }

  global.SecureFormIntegrity = {
    INTEGRITY_FIELD,
    collectFormFields,
    signFields,
    attachIntegrityGuard,
    lockFormUntilReload,
    showFormError,
  };
})(typeof window !== "undefined" ? window : globalThis);
