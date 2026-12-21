"use strict";

// Security note: JWT stays strictly in JS memory (never written to localStorage).
const state = {
  token: null,
  user: null,
  secrets: [],
};

const TAB_META = {
  overview: ["Security Overview", "Real-time view of SecureVault API protections and encrypted vault operations."],
  vault: ["Encrypted Vault", "Store AES-256-GCM secrets, run safe parameterized searches, and inspect decrypted payloads."],
  sharing: ["Capability Sharing", "Issue, revoke, and redeem expiring SHA-256-hashed capability codes."],
  audit: ["Security Audit Logs", "Inspect your own non-sensitive security events and denied access attempts."],
  account: ["Account & Authentication", "Register with Argon2id hashing and authenticate for a short-lived Bearer JWT."],
};

function el(id) {
  return document.getElementById(id);
}

function showToast(message, isError = false) {
  const toast = el("toast");
  toast.textContent = message;
  toast.className = `toast ${isError ? "toast-err" : "toast-ok"}`;
  window.clearTimeout(showToast._timer);
  showToast._timer = window.setTimeout(() => toast.classList.add("hidden"), 4500);
}

function formatDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleString();
}

function makeCell(text, className = "") {
  const td = document.createElement("td");
  if (className) td.className = className;
  td.textContent = text;
  return td;
}

function makeBadge(label, variant) {
  const span = document.createElement("span");
  span.className = `badge badge-${variant}`;
  span.textContent = label;
  return span;
}

async function apiFetch(path, { method = "GET", body = null, auth = false } = {}) {
  const headers = {};
  if (body !== null) headers["Content-Type"] = "application/json";
  if (auth) {
    if (!state.token) {
      throw new Error("Please sign in first on the Account / Auth tab.");
    }
    headers["Authorization"] = `Bearer ${state.token}`;
  }

  const res = await fetch(path, {
    method,
    headers,
    body: body !== null ? JSON.stringify(body) : null,
  });

  const isJson = (res.headers.get("content-type") || "").includes("application/json");
  const data = isJson ? await res.json() : null;

  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    if (data && data.detail) {
      detail = Array.isArray(data.detail)
        ? data.detail.map((e) => e.msg || String(e)).join("; ")
        : String(data.detail);
    }
    throw new Error(detail);
  }
  return data;
}

function switchTab(tabName) {
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `tab-${tabName}`);
  });
  const meta = TAB_META[tabName] || TAB_META.overview;
  el("page-title").textContent = meta[0];
  el("page-subtitle").textContent = meta[1];

  if (tabName === "vault" && state.token) loadSecrets();
  if (tabName === "sharing" && state.token) {
    loadSecrets().then(loadCapabilitiesForSelected);
  }
  if (tabName === "audit" && state.token) loadAuditLogs();
}

function updateUserUI() {
  const statusBadge = el("user-status");
  const logoutBtn = el("logout-btn");
  if (state.user && state.token) {
    statusBadge.textContent = state.user.email;
    statusBadge.className = "badge badge-ok";
    logoutBtn.classList.remove("hidden");
    el("profile-output").textContent = JSON.stringify(state.user, null, 2);
  } else {
    statusBadge.textContent = "Not signed in";
    statusBadge.className = "badge badge-muted";
    logoutBtn.classList.add("hidden");
    el("profile-output").textContent = "Sign in to load your profile from GET /auth/me.";
    el("stat-secrets").textContent = "—";
    el("stat-events").textContent = "—";
  }
}

async function checkHealth() {
  const dot = el("health-dot");
  const text = el("health-text");
  try {
    const data = await apiFetch("/health");
    dot.className = "dot dot-ok";
    text.textContent = `API Online • DB ${data.database}`;
    el("stat-health").textContent = "Healthy";
    el("stat-version").textContent = `${data.service} v${data.version || "1.0.0"}`;
  } catch (err) {
    dot.className = "dot dot-err";
    text.textContent = "API / DB Unreachable";
    el("stat-health").textContent = "Offline";
    el("stat-version").textContent = err.message;
  }
}

function renderSecrets(secrets) {
  state.secrets = secrets;
  const tbody = el("secrets-tbody");
  tbody.textContent = "";

  const select = el("cap-secret-id");
  const prevVal = select.value;
  select.textContent = "";

  if (!secrets.length) {
    const tr = document.createElement("tr");
    const td = makeCell("No matching secrets found.", "muted center");
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.appendChild(tr);

    const opt = document.createElement("option");
    opt.value = "";
    opt.textContent = "No secrets available";
    select.appendChild(opt);
    return;
  }

  for (const s of secrets) {
    const tr = document.createElement("tr");
    tr.appendChild(makeCell(s.title));
    tr.appendChild(makeCell(s.description || "—", "muted"));
    tr.appendChild(makeCell(`v${s.encryption_version}`));
    tr.appendChild(makeCell(formatDate(s.created_at), "muted"));

    const actionsTd = document.createElement("td");
    const row = document.createElement("div");
    row.className = "btn-row";
    row.style.marginTop = "0";

    const viewBtn = document.createElement("button");
    viewBtn.type = "button";
    viewBtn.className = "btn btn-secondary btn-sm";
    viewBtn.textContent = "Decrypt";
    viewBtn.addEventListener("click", () => decryptSecret(s.id));

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn btn-danger btn-sm";
    delBtn.textContent = "Delete";
    delBtn.addEventListener("click", () => deleteSecret(s.id, s.title));

    row.append(viewBtn, delBtn);
    actionsTd.appendChild(row);
    tr.appendChild(actionsTd);
    tbody.appendChild(tr);

    const opt = document.createElement("option");
    opt.value = s.id;
    opt.textContent = s.title;
    select.appendChild(opt);
  }

  if (prevVal && secrets.some((s) => s.id === prevVal)) {
    select.value = prevVal;
  }
}

async function loadSecrets() {
  if (!state.token) return;
  try {
    const secrets = await apiFetch("/secrets", { auth: true });
    renderSecrets(secrets);
    el("stat-secrets").textContent = String(secrets.length);
  } catch (err) {
    showToast(err.message, true);
  }
}

async function decryptSecret(secretId) {
  try {
    const data = await apiFetch(`/secrets/${encodeURIComponent(secretId)}`, { auth: true });
    el("decrypted-title").textContent = `Decrypted: ${data.title}`;
    el("decrypted-meta").textContent = `ID: ${data.id} • Encryption v${data.encryption_version}`;
    el("decrypted-plaintext").textContent = data.plaintext;
    el("decrypted-card").classList.remove("hidden");
    showToast("Secret decrypted and authenticated via AES-256-GCM.");
  } catch (err) {
    showToast(err.message, true);
  }
}

async function deleteSecret(secretId, title) {
  if (!window.confirm(`Delete "${title}" and revoke its capability codes?`)) return;
  try {
    await apiFetch(`/secrets/${encodeURIComponent(secretId)}`, {
      method: "DELETE",
      auth: true,
    });
    el("decrypted-card").classList.add("hidden");
    showToast("Secret deleted.");
    await loadSecrets();
    await loadAuditLogs();
  } catch (err) {
    showToast(err.message, true);
  }
}

async function loadCapabilitiesForSelected() {
  const secretId = el("cap-secret-id").value;
  const tbody = el("caps-tbody");
  tbody.textContent = "";

  if (!state.token || !secretId) {
    const tr = document.createElement("tr");
    const td = makeCell("Select a secret above to inspect its capability codes.", "muted center");
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  try {
    const caps = await apiFetch(`/secrets/${encodeURIComponent(secretId)}/capabilities`, {
      auth: true,
    });
    if (!caps.length) {
      const tr = document.createElement("tr");
      const td = makeCell("No capability codes issued for this secret yet.", "muted center");
      td.colSpan = 5;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    const now = Date.now();
    for (const c of caps) {
      const tr = document.createElement("tr");
      tr.appendChild(makeCell(c.permission));
      tr.appendChild(makeCell(c.max_uses === null ? `${c.use_count} / ∞` : `${c.use_count} / ${c.max_uses}`));
      tr.appendChild(makeCell(formatDate(c.expires_at), "muted"));

      const statusTd = document.createElement("td");
      const isExpired = new Date(c.expires_at).getTime() <= now;
      const isExhausted = c.max_uses !== null && c.use_count >= c.max_uses;
      if (c.revoked) statusTd.appendChild(makeBadge("Revoked", "err"));
      else if (isExpired) statusTd.appendChild(makeBadge("Expired", "warn"));
      else if (isExhausted) statusTd.appendChild(makeBadge("Exhausted", "warn"));
      else statusTd.appendChild(makeBadge("Active", "ok"));
      tr.appendChild(statusTd);

      const actionTd = document.createElement("td");
      if (!c.revoked) {
        const revBtn = document.createElement("button");
        revBtn.type = "button";
        revBtn.className = "btn btn-danger btn-sm";
        revBtn.textContent = "Revoke";
        revBtn.addEventListener("click", () => revokeCapability(c.id));
        actionTd.appendChild(revBtn);
      } else {
        actionTd.textContent = "—";
      }
      tr.appendChild(actionTd);
      tbody.appendChild(tr);
    }
  } catch (err) {
    showToast(err.message, true);
  }
}

async function revokeCapability(capabilityId) {
  try {
    await apiFetch(`/capabilities/${encodeURIComponent(capabilityId)}/revoke`, {
      method: "POST",
      auth: true,
    });
    showToast("Capability code revoked immediately.");
    await loadCapabilitiesForSelected();
    await loadAuditLogs();
  } catch (err) {
    showToast(err.message, true);
  }
}

async function loadAuditLogs() {
  if (!state.token) return;
  try {
    const logs = await apiFetch("/audit-logs?limit=50", { auth: true });
    el("stat-events").textContent = String(logs.length);
    const tbody = el("audit-tbody");
    tbody.textContent = "";

    if (!logs.length) {
      const tr = document.createElement("tr");
      const td = makeCell("No audit events yet.", "muted center");
      td.colSpan = 5;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const log of logs) {
      const tr = document.createElement("tr");
      tr.appendChild(makeCell(formatDate(log.created_at), "muted"));
      tr.appendChild(makeCell(log.action));

      const outcomeTd = document.createElement("td");
      const variant = log.outcome === "success" ? "ok" : log.outcome === "denied" ? "err" : "warn";
      outcomeTd.appendChild(makeBadge(log.outcome, variant));
      tr.appendChild(outcomeTd);

      const resText = log.resource_type ? `${log.resource_type}` : "—";
      tr.appendChild(makeCell(resText, "muted"));
      tr.appendChild(makeCell(log.detail || "—", "muted"));
      tbody.appendChild(tr);
    }
  } catch (err) {
    showToast(err.message, true);
  }
}

function wireEvents() {
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  document.querySelectorAll("[data-jump]").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.jump));
  });

  el("refresh-health-btn").addEventListener("click", checkHealth);
  el("refresh-secrets-btn").addEventListener("click", loadSecrets);
  el("refresh-caps-btn").addEventListener("click", loadCapabilitiesForSelected);
  el("refresh-audit-btn").addEventListener("click", loadAuditLogs);
  el("cap-secret-id").addEventListener("change", loadCapabilitiesForSelected);
  el("close-decrypted-btn").addEventListener("click", () => {
    el("decrypted-card").classList.add("hidden");
    el("decrypted-plaintext").textContent = "";
  });

  el("logout-btn").addEventListener("click", () => {
    state.token = null;
    state.user = null;
    state.secrets = [];
    el("decrypted-card").classList.add("hidden");
    el("new-cap-box").classList.add("hidden");
    el("secrets-tbody").textContent = "";
    el("caps-tbody").textContent = "";
    el("audit-tbody").textContent = "";
    updateUserUI();
    showToast("Signed out. In-memory JWT cleared.");
  });

  el("register-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const user = await apiFetch("/auth/register", {
        method: "POST",
        body: {
          full_name: el("reg-name").value,
          email: el("reg-email").value,
          password: el("reg-password").value,
        },
      });
      el("reg-password").value = "";
      el("login-email").value = user.email;
      showToast(`Registered ${user.email}. You can now sign in!`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  el("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const data = await apiFetch("/auth/login", {
        method: "POST",
        body: {
          email: el("login-email").value,
          password: el("login-password").value,
        },
      });
      el("login-password").value = "";
      state.token = data.access_token;
      state.user = data.user;
      updateUserUI();
      showToast(`Welcome, ${data.user.full_name}! Token expires in ${data.expires_in_minutes} min.`);
      await Promise.all([loadSecrets(), loadAuditLogs()]);
      switchTab("vault");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  el("create-secret-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/secrets", {
        method: "POST",
        auth: true,
        body: {
          title: el("secret-title").value,
          description: el("secret-desc").value || null,
          plaintext: el("secret-plaintext").value,
        },
      });
      el("secret-title").value = "";
      el("secret-desc").value = "";
      el("secret-plaintext").value = "";
      showToast("Secret encrypted with AES-256-GCM and saved.");
      await Promise.all([loadSecrets(), loadAuditLogs()]);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  el("search-secret-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const q = el("search-query").value;
    try {
      const results = await apiFetch(`/secrets/search?q=${encodeURIComponent(q)}`, { auth: true });
      renderSecrets(results);
      showToast(`Parameterized search returned ${results.length} match(es).`);
      await loadAuditLogs();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  el("clear-search-btn").addEventListener("click", () => {
    el("search-query").value = "";
    loadSecrets();
  });

  document.querySelectorAll(".chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      el("search-query").value = chip.dataset.payload;
      el("search-secret-form").requestSubmit();
    });
  });

  el("create-cap-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const secretId = el("cap-secret-id").value;
    if (!secretId) {
      showToast("Select a secret first.", true);
      return;
    }
    const maxUsesRaw = el("cap-max-uses").value.trim();
    try {
      const data = await apiFetch(`/secrets/${encodeURIComponent(secretId)}/share`, {
        method: "POST",
        auth: true,
        body: {
          expires_in_minutes: Number(el("cap-ttl").value),
          max_uses: maxUsesRaw ? Number(maxUsesRaw) : null,
          permission: "read",
        },
      });
      el("new-cap-code").textContent = data.capability_code;
      el("new-cap-box").classList.remove("hidden");
      el("redeem-code").value = data.capability_code;
      showToast("Capability code issued. Raw code is shown only once!");
      await Promise.all([loadCapabilitiesForSelected(), loadAuditLogs()]);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  el("redeem-cap-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const wrap = el("redeem-result-wrap");
    try {
      const data = await apiFetch("/shared/redeem", {
        method: "POST",
        body: { capability_code: el("redeem-code").value },
      });
      const rem = data.remaining_uses === null ? "unlimited" : String(data.remaining_uses);
      el("redeem-meta").textContent = `${data.title} • Remaining uses: ${rem} • Expires: ${formatDate(data.expires_at)}`;
      el("redeem-output").textContent = data.plaintext;
      wrap.classList.remove("hidden");
      showToast("Shared secret retrieved using capability code.");
      if (state.token) await Promise.all([loadCapabilitiesForSelected(), loadAuditLogs()]);
    } catch (err) {
      wrap.classList.add("hidden");
      showToast(err.message, true);
    }
  });
}

wireEvents();
updateUserUI();
checkHealth();
