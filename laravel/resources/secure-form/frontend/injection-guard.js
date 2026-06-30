/**
 * Injection-oriented client checks (OWASP A05:2025) — FORTRESS Secure Form module.
 */
(function (global) {
  const SCHEMA_FIELD = "sf_field_schema";

  const TYPE_MAP = {
    text: "text",
    search: "text",
    password: "password",
    email: "email",
    url: "url",
    tel: "tel",
    number: "int",
    range: "int",
    hidden: "hidden",
    textarea: "textarea",
    select: "text",
  };

  const BLOCKED = [
    // SQLi: boolean-based tautologies (e.g. OR 1=1)
    /(\b(or|and)\b\s*[\w'"]+\s*(=|like)\s*[\w'"]+)/i,
    // SQLi: comments / statement chaining
    /(--|#|\/\*|\*\/)/,
    // SQLi: quote termination + new statement
    /(\'\s*;\s*|\")\s*;\s*/,
    // XSS: <script> tags
    /<\s*script\b/i,
    // XSS: javascript: URLs in href/src
    /\bjavascript\s*:/i,
    // XSS: inline event handlers (onerror=, onclick=)
    /\bon\w+\s*=/i,
    // XSS: dangerous embedded content tags
    /<\s*(iframe|object|embed|svg)\b/i,
    // Command injection: shell chaining
    /(\|\||&&)/,
    // Command injection: subshell / command substitution
    /[`$]/,
    // SQLi: DML/DDL keywords (UNION SELECT, etc.)
    /\b(union\s+select|insert\s+into|drop\s+table|delete\s+from)\b/i,
  ];

  const RULE_PATTERNS = {
    // Alphanumeric ID (no spaces or symbols)
    alnum: /^[a-zA-Z0-9]+$/,
    // URL slug: lowercase, digits, hyphen
    slug: /^[a-z0-9]+(?:-[a-z0-9]+)*$/,
    // Email: simple user@domain.tld
    email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
    // Integer: optional leading minus
    int: /^-?\d+$/,
    // Decimal: optional minus, single dot
    float: /^-?\d+(\.\d+)?$/,
    // URL: must start with http:// or https://
    url: /^https?:\/\/.+/i,
    // Phone: digits, spaces, dashes, parens; optional leading +
    tel: /^\+?[0-9\s\-()]{6,20}$/,
    // Hidden / token: alphanumeric, underscore, hyphen
    hidden: /^[a-zA-Z0-9_\-]+$/,
    // Text: letters, numbers, punctuation, whitespace, newlines
    text: /^[\p{L}\p{N}\p{P}\p{Zs}\r\n]+$/u,
    // Textarea: same as text, multi-line
    textarea: /^[\p{L}\p{N}\p{P}\p{Zs}\r\n]+$/u,
    // Person name: letters (incl. marks), space, apostrophe, dot, hyphen
    name: /^[\p{L}\p{M}\s'.-]{1,200}$/u,
  };

  function defaultMaxLength(el, host) {
    const fromHost = host.getAttribute("injection-max-length");
    if (fromHost && /^\d+$/.test(fromHost)) return parseInt(fromHost, 10);
    const fromEl = el.getAttribute("maxlength");
    if (fromEl && /^\d+$/.test(fromEl)) return parseInt(fromEl, 10);
    return 1000;
  }

  function inferRule(el, host) {
    const explicit =
      el.getAttribute("data-sf-rule") || el.getAttribute("sf-rule") || "";
    const htmlType = (el.getAttribute("type") || "").toLowerCase();
    const tag = el.tagName.toLowerCase();
    let type =
      explicit.trim().toLowerCase() ||
      TYPE_MAP[htmlType] ||
      TYPE_MAP[tag] ||
      "text";

    const rule = {
      type,
      required: el.hasAttribute("required"),
      maxLength: defaultMaxLength(el, host),
    };

    if (type === "int" || htmlType === "number") {
      if (el.hasAttribute("min"))
        rule.min = parseInt(el.getAttribute("min"), 10);
      if (el.hasAttribute("max"))
        rule.max = parseInt(el.getAttribute("max"), 10);
    }
    if (type === "password") {
      rule.minLength = parseInt(el.getAttribute("minlength") || "8", 10);
    }

    return rule;
  }

  function collectFieldElements(root) {
    return root.querySelectorAll(
      "input[name]:not([type=submit]):not([type=button]):not([type=image]):not([type=reset]), textarea[name], select[name]",
    );
  }

  function buildSchema(root, host) {
    const schema = {};
    collectFieldElements(root).forEach((el) => {
      const name = el.getAttribute("name");
      if (!name) return;
      schema[name] = inferRule(el, host);
    });
    return schema;
  }

  function containsBlocked(value) {
    const str = String(value ?? "");
    if (str === "") return false;
    return BLOCKED.some((re) => re.test(str));
  }

  function validateValue(value, rule) {
    const str = String(value ?? "").trim();
    if (str === "" && !rule.required) return { valid: true, message: "" };
    if (str === "" && rule.required) {
      return { valid: false, message: "This field is required." };
    }
    if (rule.maxLength && str.length > rule.maxLength) {
      return { valid: false, message: `Maximum ${rule.maxLength} characters.` };
    }
    if (containsBlocked(str)) {
      return { valid: false, message: "Input matches a blocked dangerous pattern." };
    }
    if (rule.type === "password" && str.length < (rule.minLength || 8)) {
      return { valid: false, message: "Password must be at least 8 characters." };
    }
    const pattern = RULE_PATTERNS[rule.type] || RULE_PATTERNS.text;
    if (!pattern.test(str)) {
      return { valid: false, message: "Invalid input format." };
    }
    if (rule.type === "int") {
      const n = parseInt(str, 10);
      if (rule.min !== undefined && n < rule.min) {
        return { valid: false, message: "Value is below the minimum." };
      }
      if (rule.max !== undefined && n > rule.max) {
        return { valid: false, message: "Value is above the maximum." };
      }
    }
    return { valid: true, message: "" };
  }

  function applyAttributes(root, host) {
    if (host.getAttribute("injection-guard") === "off") return;

    collectFieldElements(root).forEach((el) => {
      const rule = inferRule(el, host);
      if (!el.hasAttribute("maxlength") && rule.maxLength) {
        el.setAttribute("maxlength", String(rule.maxLength));
      }
      el.setAttribute("autocomplete", el.getAttribute("autocomplete") || "off");
      if (rule.required) el.setAttribute("required", "");
    });
  }

  function appendSchemaHiddenInput(form, schema) {
    const hidden = document.createElement("input");
    hidden.type = "hidden";
    hidden.name = SCHEMA_FIELD;
    hidden.value = JSON.stringify(schema);
    form.appendChild(hidden);
  }

  function validateFormFields(form, schema) {
    const errors = [];
    collectFieldElements(form).forEach((el) => {
      const name = el.getAttribute("name");
      if (!name || !schema[name]) return;
      let value;
      if (el.tagName.toLowerCase() === "select") {
        value = el.value;
      } else if (el.type === "checkbox") {
        value = el.checked ? el.value || "on" : "";
      } else if (el.type === "radio") {
        if (!el.checked) return;
        value = el.value;
      } else {
        value = el.value;
      }
      const result = validateValue(value, schema[name]);
      if (!result.valid) {
        errors.push({ name, message: result.message });
        el.setCustomValidity(result.message);
      } else {
        el.setCustomValidity("");
      }
    });
    return errors;
  }

  function attachFieldResetListeners(form) {
    collectFieldElements(form).forEach((el) => {
      const clear = () => el.setCustomValidity("");
      el.addEventListener("input", clear);
      el.addEventListener("change", clear);
    });
  }

  function attachSubmitGuard(form, schema, host) {
    if (host.getAttribute("injection-guard") === "off") return;

    form.addEventListener("submit", (ev) => {
      if (form.dataset.sfIntegrityBypass === "1") return;

      const errors = validateFormFields(form, schema);
      if (errors.length) {
        ev.preventDefault();
        const first = errors[0];
        const target = form.querySelector(`[name="${CSS.escape(first.name)}"]`);
        if (target) target.reportValidity();
      }
    });
  }

  function prepareForm(form, host) {
    const schema = buildSchema(form, host);
    applyAttributes(form, host);
    appendSchemaHiddenInput(form, schema);
    attachFieldResetListeners(form);
    attachSubmitGuard(form, schema, host);
    return schema;
  }

  global.SecureFormInjection = {
    SCHEMA_FIELD,
    buildSchema,
    applyAttributes,
    prepareForm,
    validateFormFields,
    validateValue,
    containsBlocked,
  };
})(typeof window !== "undefined" ? window : globalThis);
