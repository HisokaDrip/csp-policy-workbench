"use strict";

const $ = (id) => document.getElementById(id);
const state = {
  examples: {},
  analysis: null,
  suggestion: null,
  diff: null,
  view: "overview",
  analysisSequence: 0,
  diffSequence: 0,
};
let analysisTimer;
let diffTimer;
let toastTimer;

function el(tag, className = "", text = null) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== null && text !== undefined) node.textContent = String(text);
  return node;
}

function clear(node) {
  node.replaceChildren();
  return node;
}

function showError(message) {
  $("error").textContent = message || "";
  $("error").hidden = !message;
}

async function api(path, data) {
  const options = data === undefined ? {} : {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(data),
  };
  const response = await fetch(path, options);
  let body;
  try {
    body = await response.json();
  } catch {
    throw new Error("Unexpected response from server (" + response.status + ").");
  }
  if (!response.ok) throw new Error(body.error || "Request failed (" + response.status + ").");
  return body;
}

function attempt(fn) {
  return async (...args) => {
    try {
      showError("");
      return await fn(...args);
    } catch (error) {
      showError(error.message);
    }
  };
}

function toast(message) {
  $("toast").textContent = message;
  $("toast").hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $("toast").hidden = true; }, 2200);
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast("Copied to clipboard");
  } catch {
    showError("Clipboard access is unavailable. Select the text and copy it manually.");
  }
}

function table(headers, rows) {
  const wrap = el("div", "table-wrap");
  const t = el("table");
  const thead = el("thead");
  const tr = el("tr");
  for (const h of headers) tr.append(el("th", "", h));
  thead.append(tr);
  const tbody = el("tbody");
  for (const row of rows) {
    const r = el("tr");
    r.append(...row);
    tbody.append(r);
  }
  t.append(thead, tbody);
  wrap.append(t);
  return wrap;
}

function cell(content, className = "") {
  const td = el("td", className);
  if (content instanceof Node) td.append(content);
  else td.textContent = content ?? "";
  return td;
}

function tokens(values, sources = []) {
  const wrap = el("div", "tokens");
  if (values === null) {
    wrap.append(el("span", "muted", "—"));
    return wrap;
  }
  if (!values.length) {
    wrap.append(el("span", "muted", "(none)"));
    return wrap;
  }
  values.forEach((v, i) => {
    wrap.append(el("span", "token " + (sources[i]?.kind || ""), v));
  });
  return wrap;
}

function formatted(policy) {
  return policy.directives.map(d => [d.name, ...d.values].join(" ")).join(";\n");
}

function headerText(policies, multiline = false) {
  return policies.map(p => {
    const name = p.report_only ? "Content-Security-Policy-Report-Only" : "Content-Security-Policy";
    if (multiline && policies.length === 1 && !p.report_only) return formatted(p);
    return name + ": " + p.serialized;
  }).join("\n");
}

function switchView(view) {
  if (!["overview", "check", "reports", "diff"].includes(view)) view = "overview";
  state.view = view;
  for (const section of document.querySelectorAll(".view")) {
    section.hidden = section.id !== "view-" + view;
  }
  for (const tab of document.querySelectorAll(".tab")) {
    const active = tab.dataset.view === view;
    tab.classList.toggle("active", active);
    if (active) tab.setAttribute("aria-current", "page");
    else tab.removeAttribute("aria-current");
  }
  if (view === "check") renderCheckPolicy();
  window.scrollTo(0, 0);
}

const inlineLabels = {
  all: "All inline allowed",
  overridden: "Inline override ignored",
  restricted: "Nonce / hash",
  blocked: "No inline",
};

async function analyze() {
  const sequence = ++state.analysisSequence;
  try {
    const data = await api("/api/analyze", {policy: $("policy").value});
    if (sequence !== state.analysisSequence) return;
    state.analysis = data;
    showError("");
    renderAnalysis();
  } catch (error) {
    if (sequence === state.analysisSequence) showError(error.message);
  }
}

function renderAnalysis() {
  const {lint, policies} = state.analysis;
  const panel = document.querySelector(".score-panel");
  panel.classList.remove("tone-bad", "tone-mid", "tone-good");
  panel.classList.add(lint.score < 50 ? "tone-bad" : lint.score < 80 ? "tone-mid" : "tone-good");
  $("grade").textContent = lint.grade;
  $("score").textContent = lint.score;
  $("score-bar").style.width = lint.score + "%";
  $("score-title").textContent =
    lint.score < 50 ? "Significant exposure" :
    lint.score < 80 ? "Needs tightening" :
    lint.score < 90 ? "Mostly restricted" : "Strong restrictions";

  const counts = clear($("severity-counts"));
  for (const severity of ["critical", "high", "medium", "low", "info"]) {
    const c = el("span", "count");
    c.append(el("i", severity), el("strong", "", lint.counts[severity]), document.createTextNode(severity));
    counts.append(c);
  }
  const ps = $("policy-scores");
  ps.hidden = policies.length < 2;
  if (policies.length > 1) {
    ps.textContent = lint.policies.map(p =>
      "Policy " + p.policy + ": " + p.grade + " (" + p.score + ")" + (p.report_only ? " report only" : "")
    ).join("  ·  ") + ". Overall grade uses the strongest enforced policy.";
  }

  const root = clear($("directives"));
  const fallbacks = clear($("fallbacks"));
  const total = policies.reduce((n, p) => n + p.directives.length, 0);
  $("directive-count").textContent =
    total + " directive" + (total === 1 ? "" : "s") + " · " + policies.length + " " + (policies.length === 1 ? "policy" : "policies");

  if (!policies.length) root.append(el("div", "empty", "No directives found."));
  policies.forEach((p, i) => {
    if (policies.length > 1 || p.report_only) {
      root.append(el("div", "subhead", "Policy " + (i + 1) + (p.report_only ? " — report only" : "")));
      fallbacks.append(el("div", "subhead", "Policy " + (i + 1)));
    }
    const rows = p.directives.map(d => [
      cell(d.name, "directive"),
      cell(tokens(d.values, d.sources)),
      cell(d.inline ? inlineLabels[d.inline] : (d.known ? "—" : "Unknown directive"), "muted"),
    ]);
    root.append(table(["Directive", "Sources", "Inline behavior"], rows));
    if (p.reporting) {
      root.append(el("div", "report-line",
        "Violations → " + p.reporting.directive + ": " + p.reporting.targets.join(", ")));
    }
    fallbacks.append(table(["Resource directive", "Governed by", "Lookup order"],
      p.effective.map(e => [
        cell(e.directive, "directive"),
        cell(e.governing || "Unrestricted", "wrap"),
        cell(e.chain.join(" → "), "muted"),
      ])));
  });
  renderFindings();
  renderCheckPolicy();
}

function renderFindings() {
  if (!state.analysis) return;
  const root = clear($("findings"));
  const filter = $("severity-filter").value;
  const findings = state.analysis.lint.findings.filter(f => filter === "all" || f.severity === filter);
  if (!findings.length) {
    root.append(el("div", "empty", "No findings to show."));
    return;
  }
  for (const f of findings) {
    const item = el("article", "finding");
    const top = el("div", "finding-top");
    top.append(el("span", "badge " + f.severity, f.severity));
    let where = f.directive || "policy";
    if (state.analysis.policies.length > 1) where = "Policy " + f.policy + " · " + where;
    top.append(el("span", "finding-directive", where));
    const fix = el("p", "fix");
    fix.append(el("b", "", "Fix: "), document.createTextNode(f.fix));
    item.append(top, el("p", "", f.message), fix);
    root.append(item);
  }
}

function renderCheckPolicy() {
  const policies = state.analysis?.policies || [];
  $("check-policy").textContent = policies.length
    ? policies.map((p, i) =>
        (policies.length > 1 ? "# Policy " + (i + 1) + (p.report_only ? " (report only)" : "") + "\n" :
          p.report_only ? "# Report only\n" : "") + formatted(p)
      ).join("\n\n")
    : "(empty policy)";
}

function checkPayload() {
  const type = $("resource-type").value;
  const inline = $("inline").checked || type.endsWith("-attr");
  return {
    policy: $("policy").value,
    resource: $("resource").value,
    type,
    origin: $("origin").value,
    nonce: $("nonce").value,
    integrity: $("integrity").value,
    inline,
    content: inline ? $("inline-content").value : null,
    dynamic: $("dynamic").checked,
    redirected: $("redirected").checked,
  };
}

async function runCheck() {
  const result = await api("/api/check", checkPayload());
  const root = clear($("check-result"));
  const verdict = el("div", "verdict");
  const kind = result.allowed ? "allowed" : "blocked";
  verdict.append(el("div", "verdict-icon " + kind, result.allowed ? "✓" : "×"));
  const text = el("div");
  text.append(
    el("h3", kind, result.allowed ? "Allowed" : "Blocked"),
    el("p", "", result.resource),
  );
  verdict.append(text);
  root.append(verdict);

  if (!result.results.length) root.append(el("div", "empty", result.reason));
  for (const r of result.results) {
    const detail = el("div", "result-detail");
    const dl = el("dl", "detail-grid");
    const entries = [
      ["Policy", r.policy + (r.report_only ? " (report only)" : "") + " — " + (r.allowed ? "allowed" : "blocked")],
      ["Effective directive", r.directive
        ? r.directive + (r.directive !== r.requested_directive ? "  (fallback for " + r.requested_directive + ")" : "")
        : "None"],
      ["Matched source", r.matched || "—"],
      ["Explanation", r.reason],
    ];
    for (const [key, value] of entries) dl.append(el("dt", "", key), el("dd", "", value));
    detail.append(dl);
    root.append(detail);
  }
}

function updateInline() {
  const attr = $("resource-type").value.endsWith("-attr");
  const inline = $("inline").checked || attr;
  $("inline-fields").hidden = !inline;
  $("resource").disabled = inline;
  $("resource").required = !inline;
}

async function generateSuggestion() {
  const result = await api("/api/suggest", {
    reports: $("reports-input").value,
    mode: $("report-mode").value,
    policy: $("report-use-editor").checked ? $("policy").value : "",
  });
  state.suggestion = result;
  const formats = result.formats.map(f => f === "legacy" ? "legacy csp-report" : "Reporting API");
  $("report-summary").textContent = result.total + " reports · " + formats.join(", ");
  const root = clear($("report-output"));
  root.append(el("pre", "code-block suggested", result.formatted));

  const meta = el("div", "output-meta");
  meta.append(el("span", "grade-chip",
    "Grade " + result.lint.grade + " · " + result.lint.score + "/100"));
  const actions = el("div", "actions");
  const copyButton = el("button", "button small", "Copy header");
  copyButton.addEventListener("click", () => copy("Content-Security-Policy: " + result.policy));
  const compareButton = el("button", "button small", "Review diff");
  compareButton.addEventListener("click", attempt(async () => {
    $("diff-before").value = result.baseline.replaceAll("; ", ";\n");
    $("diff-after").value = result.formatted;
    switchView("diff");
    await runDiff();
  }));
  const useButton = el("button", "button small primary", "Open in editor");
  useButton.addEventListener("click", async () => {
    $("policy").value = result.formatted;
    switchView("overview");
    await analyze();
  });
  actions.append(copyButton, compareButton, useButton);
  meta.append(actions);
  root.append(meta);

  if (result.warnings.length) {
    const list = el("ul", "notes");
    for (const warning of result.warnings) list.append(el("li", "", warning));
    root.append(list);
  }

  const groups = clear($("report-groups"));
  for (const group of result.groups) {
    const section = el("div", "group");
    section.append(el("div", "group-title",
      group.directive + "  ·  " + group.count + " report" + (group.count === 1 ? "" : "s")));
    section.append(table(["Blocked resource", "Count", "Suggested source"],
      group.entries.map(e => [
        cell(e.blocked || "(empty)", "wrap"),
        cell(String(e.count)),
        cell(e.source ? tokens([e.source]) : el("span", "muted", "Not added — review manually")),
      ])));
    groups.append(section);
  }
  $("report-groups-panel").hidden = false;
}

async function runDiff() {
  const sequence = ++state.diffSequence;
  const result = await api("/api/diff", {
    before: $("diff-before").value,
    after: $("diff-after").value,
  });
  if (sequence !== state.diffSequence) return;
  state.diff = result;
  renderDiff();
}

function changedTokens(values, changed, kind, prefix) {
  const wrap = el("div", "tokens");
  if (!values.length) return tokens(values);
  for (const v of values) {
    const differs = changed.includes(v);
    wrap.append(el("span", "token" + (differs ? " " + kind : ""), (differs ? prefix : "") + v));
  }
  return wrap;
}

function renderDiff() {
  const result = state.diff;
  if (!result) return;
  for (const side of ["before", "after"]) {
    const info = result[side + "_lint"];
    const node = $("diff-" + side + "-grade");
    node.textContent = "Grade " + info.grade + " · " + info.score + "/100";
    node.className = "grade-chip";
  }
  const c = result.counts;
  $("diff-summary").textContent = result.identical
    ? "The policies are equivalent."
    : c.changed + " changed · " + c.added + " added · " + c.removed + " removed · " + c.unchanged + " unchanged";

  const root = clear($("diff-results"));
  for (const pair of result.policies) {
    if (result.policies.length > 1) root.append(el("div", "subhead", "Policy " + pair.policy));
    if (pair.disposition_changed) root.append(el("div", "report-line", "Enforcement mode changed."));
    const changes = pair.changes.filter(ch => ch.status !== "unchanged" || $("diff-unchanged").checked);
    const rows = changes.map(ch => {
      const name = el("div");
      name.append(el("div", "", ch.directive));
      const changed = ch.status === "changed";
      return [
        cell(name, "directive"),
        cell(el("span", "badge " + ch.status, ch.status)),
        cell(changed ? changedTokens(ch.before, ch.removed, "minus", "− ") : tokens(ch.before)),
        cell(changed ? changedTokens(ch.after, ch.added, "plus", "+ ") : tokens(ch.after)),
      ];
    });
    if (rows.length) root.append(table(["Directive", "Change", "Before", "After"], rows));
  }
  if (!root.childNodes.length) root.append(el("div", "empty", "No directive changes."));
}

async function loadPolicy(name) {
  $("policy").value = state.examples[name] || "";
  await analyze();
}

function bindEvents() {
  document.querySelectorAll("[data-view]").forEach(button => {
    button.addEventListener("click", attempt(async () => {
      switchView(button.dataset.view);
      if (button.dataset.view === "diff" && !state.diff) {
        if (!$("diff-before").value) $("diff-before").value = $("policy").value;
        if (!$("diff-after").value) $("diff-after").value = state.examples.strict || "";
        await runDiff();
      }
    }));
  });
  document.querySelectorAll("[data-load]").forEach(button => {
    button.addEventListener("click", attempt(() => loadPolicy(button.dataset.load)));
  });

  $("policy").addEventListener("input", () => {
    clearTimeout(analysisTimer);
    analysisTimer = setTimeout(analyze, 220);
  });
  $("severity-filter").addEventListener("change", renderFindings);
  $("format-policy").addEventListener("click", attempt(async () => {
    const data = await api("/api/analyze", {policy: $("policy").value});
    $("policy").value = headerText(data.policies, true);
    await analyze();
  }));
  $("copy-policy").addEventListener("click", attempt(async () => {
    const data = await api("/api/analyze", {policy: $("policy").value});
    await copy(headerText(data.policies));
  }));

  $("check-form").addEventListener("submit", (event) => {
    event.preventDefault();
    $("batch-panel").hidden = true;
    attempt(runCheck)();
  });
  $("resource-type").addEventListener("change", updateInline);
  $("inline").addEventListener("change", updateInline);

  for (const [id, key] of [
    ["load-legacy-reports", "legacy_reports"],
    ["load-modern-reports", "modern_reports"],
  ]) {
    $(id).addEventListener("click", attempt(async () => {
      $("reports-input").value = state.examples[key] || "";
      await generateSuggestion();
    }));
  }
  $("reports-file").addEventListener("change", attempt(async (event) => {
    const file = event.target.files[0];
    if (!file) return;
    if (file.size > 900 * 1024) throw new Error("Report file is too large (maximum 900 KB).");
    $("reports-input").value = await file.text();
    event.target.value = "";
    await generateSuggestion();
  }));
  $("generate-report").addEventListener("click", attempt(generateSuggestion));
  $("report-mode").addEventListener("change", () => {
    if ($("reports-input").value.trim()) attempt(generateSuggestion)();
  });

  $("run-diff").addEventListener("click", attempt(runDiff));
  for (const id of ["diff-before", "diff-after"]) {
    $(id).addEventListener("input", () => {
      clearTimeout(diffTimer);
      diffTimer = setTimeout(attempt(runDiff), 250);
    });
  }
  $("diff-unchanged").addEventListener("change", renderDiff);
  $("diff-current").addEventListener("click", attempt(async () => {
    $("diff-before").value = $("policy").value;
    await runDiff();
  }));
  $("diff-examples").addEventListener("click", attempt(async () => {
    $("diff-before").value = state.examples.legacy || "";
    $("diff-after").value = state.examples.strict || "";
    await runDiff();
  }));
}

async function init() {
  bindEvents();
  const data = await api("/api/examples");
  state.examples = data.examples;
  for (const type of data.resource_types) {
    const option = el("option", "", type);
    option.value = type;
    $("resource-type").append(option);
  }
  updateInline();

  const params = new URLSearchParams(location.search);
  await loadPolicy(params.get("policy") === "strict" ? "strict" : "legacy");
  const view = params.get("view") || "overview";
  switchView(view);

  $("resource").value = params.get("url") || "https://example.com/assets/app.js";
  if (params.has("type")) $("resource-type").value = params.get("type");
  if (params.has("origin")) $("origin").value = params.get("origin");
  updateInline();

  if (view === "check") {
    await runCheck();
    const samples = [
      ["/assets/app.js", "script"],
      ["https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js", "script"],
      ["https://images.example.net/banner.webp", "img"],
      ["https://api.example.com:8443/v1/status", "connect"],
      ["data:image/png;base64,iVBORw0KGgo=", "img"],
      ["https://example.com/embed", "frame"],
    ];
    const origin = $("origin").value;
    const results = await Promise.all(samples.map(([resource, type]) =>
      api("/api/check", {policy: $("policy").value, resource, type, origin})));
    $("batch-results").replaceChildren(table(
      ["Result", "Type", "Resource", "Directive", "Matched source"],
      results.map(r => [
        cell(el("span", "badge " + (r.allowed ? "allowed" : "blocked"), r.allowed ? "Allowed" : "Blocked")),
        cell(r.type, "muted"),
        cell(r.resource, "wrap"),
        cell(r.directive || "—", "directive"),
        cell(r.matched || "—", "wrap"),
      ])
    ));
    $("batch-panel").hidden = false;
  } else if (view === "reports") {
    const key = params.get("format") === "api" ? "modern_reports" : "legacy_reports";
    $("reports-input").value = state.examples[key] || "";
    await generateSuggestion();
  } else if (view === "diff") {
    $("diff-before").value = state.examples.legacy || "";
    $("diff-after").value = state.examples.strict || "";
    await runDiff();
  }
}

init().catch(error => showError(error.message));
