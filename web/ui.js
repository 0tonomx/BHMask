"use strict";
(() => {
  const el = (id) => document.getElementById(id);
  const source = el("source"),
    password = el("password"),
    mapFile = el("map-file"),
    zipFile = el("zip-file");
  const PAGE = 12,
    MAX_TEXT = 4 * 1024 * 1024;
  const AI_PROMPT =
    "When writing up a finding from this masked BloodHound data, include the full masked ObjectIdentifier and displayed name for every node, in path order. For each relationship, give its exact label and the masked IDs of its source and target so its direction is clear. Copy identifiers verbatim. Include a JSON object with an edges array, where each edge has source and target set to full masked object IDs, and type set to the relationship label. Mark any missing identifier or relationship as unknown.";
  let locked = true,
    busy = false,
    demoMode = false,
    worker = null;
  let selectedMap = null,
    selectedZip = null,
    pendingDraft = null,
    revision = 0,
    epoch = 0,
    timer,
    result = null,
    page = 0;
  const number = (n) => n.toLocaleString("en-US");
  function msg(id, text) {
    const target = el(id);
    target.textContent = text;
    target.hidden = !text;
  }
  function node(tag, value, className) {
    const n = document.createElement(tag);
    n.textContent = value;
    if (className) n.className = className;
    return n;
  }
  function clearResult() {
    result = null;
    graphView.set(null);
    page = 0;
    el("output").replaceChildren();
    el("output").hidden = true;
    el("empty").hidden = false;
    el("copy").disabled = true;
    el("save").disabled = true;
    el("rows").replaceChildren();
    el("table-area").hidden = true;
    el("pager").hidden = true;
    el("review-label").hidden = true;
    el("review").checked = false;
    el("match-count").textContent = "0";
    el("file-format").textContent = "";
    msg(
      "match-empty",
      "Masked references and their original object IDs will appear here.",
    );
    el("empty-title").textContent =
      locked && source.value ? "Unlock a mapping" : "Waiting for a finding";
    el("empty-hint").textContent = locked
      ? "Unlock a map and paste a report to see the original identities."
      : "Paste a report in the masked finding editor.";
    el("result-info").textContent = locked ? "Map locked" : "Ready";
    msg("report-notice", "");
  }
  function stopWorker() {
    clearTimeout(timer);
    revision++;
    epoch++;
    if (worker) worker.terminate();
    worker = null;
  }
  function filesChanged() {
    el("map-name").textContent = selectedMap?.name || "Choose .bhmap";
    el("zip-name").textContent = selectedZip?.name || "Choose test.zip";
    msg("map-error", "");
  }
  function reset() {
    stopWorker();
    busy = false;
    locked = true;
    demoMode = false;
    password.value = "";
    password.type = "password";
    el("show-pass").textContent = "Show";
    el("show-pass").setAttribute("aria-label", "Show passphrase");
    el("show-pass").setAttribute("aria-pressed", "false");
    mapFile.value = "";
    zipFile.value = "";
    selectedMap = null;
    selectedZip = null;
    filesChanged();
    pendingDraft = null;
    source.value = "";
    el("report-file").value = "";
    el("example").hidden = false;
    el("example").disabled = false;
    el("lock").hidden = true;
    el("session").classList.remove("loaded", "drag");
    el("unlock-form").hidden = false;
    el("operation").hidden = true;
    el("map-state").textContent = "Locked";
    el("map-description").textContent =
      "Select your existing map. Add the masked ZIP to verify the pair.";
    inventoryChanged();
  }
  function inventoryChanged(immediately = false) {
    clearTimeout(timer);
    revision++;
    clearResult();
    const text = source.value;
    el("clear").disabled = text.length === 0;
    el("input-info").textContent = text.length
      ? number(text.length) + " characters"
      : "Text, Markdown or JSON";
    if (!text.trim() || locked || !worker) return;
    if (text.length > MAX_TEXT) {
      msg(
        "report-notice",
        "This report exceeds four million characters. Paste or open it in sections.",
      );
      return;
    }
    el("result-info").textContent = "Translating…";
    const id = revision;
    timer = setTimeout(
      () => worker?.postMessage({ op: "translate", id, source: text }),
      immediately ? 0 : 160,
    );
  }
  function table() {
    if (!result) return;
    const all = result.rows,
      review = (r) => r.status !== "Matched" || r.nameOnly;
    const uncertain = all.filter(review),
      rows = el("review").checked ? uncertain : all;
    el("review-label").hidden = !uncertain.length;
    el("match-count").textContent = number(all.length);
    const pages = Math.max(1, Math.ceil(rows.length / PAGE));
    page = Math.max(0, Math.min(page, pages - 1));
    const body = el("rows");
    body.replaceChildren();
    for (const row of rows.slice(page * PAGE, (page + 1) * PAGE)) {
      const tr = document.createElement("tr"),
        token = node("td", row.token);
      if (row.form === "short")
        token.append(node("div", "Short name", "cell-meta"));
      if (row.occurrences > 1)
        token.append(
          node("div", number(row.occurrences) + " occurrences", "cell-meta"),
        );
      const identity = node("td", ""),
        id = node("td", ""),
        status = node("td", "");
      const badge = node(
        "span",
        row.nameOnly ? "Name only" : row.status,
        "status" + (review(row) ? " review-status" : ""),
      );
      status.append(badge);
      if (row.status === "Matched") {
        const r = row.candidates[0];
        identity.append(
          node("span", r.original_name || "ID only", "original-name"),
        );
        if (r.type) identity.append(node("div", r.type, "cell-meta"));
        id.textContent = r.original_id || "Unavailable in map";
      } else if (row.status === "Ambiguous") {
        const detail = document.createElement("details");
        detail.className = "candidate-list";
        detail.append(
          node("summary", number(row.candidateCount) + " possible matches"),
        );
        for (const r of row.candidates) {
          const p = node("p", r.original_name || r.original_id);
          p.append(node("div", "Masked ID · " + r.test_id, "cell-meta"));
          detail.append(p);
        }
        if (row.candidateCount > row.candidates.length)
          detail.append(
            node(
              "p",
              "Showing the first " + row.candidates.length + " candidates.",
            ),
          );
        identity.append(detail);
        id.textContent = "Use a full masked object ID";
      } else {
        identity.append(node("span", "No match in this map", "cell-meta"));
        id.textContent = "—";
      }
      tr.append(token, identity, id, status);
      body.append(tr);
    }
    el("table-area").hidden = !rows.length;
    msg(
      "match-empty",
      rows.length
        ? ""
        : "No mapped references found. Use a full masked name or object ID from this run.",
    );
    el("pager").hidden = pages <= 1;
    el("prev").disabled = !page;
    el("next").disabled = page + 1 >= pages;
    el("page-info").textContent = "Page " + (page + 1) + " of " + pages;
  }
  function showResult(data) {
    result = data;
    graphView.set(data.graph);
    page = 0;
    el("review").checked = false;
    const output = el("output");
    output.replaceChildren();
    output.hidden = false;
    el("empty").hidden = true;
    let last = 0;
    for (const [start, end, status] of data.marks) {
      output.append(document.createTextNode(data.output.slice(last, start)));
      output.append(
        node(
          "mark",
          data.output.slice(start, end),
          status === "review" ? "review-mark" : "",
        ),
      );
      last = end;
    }
    output.append(document.createTextNode(data.output.slice(last)));
    const matched = data.rows.filter(
        (r) => r.status === "Matched" && !r.nameOnly,
      ).length,
      uncertain = data.rows.length - matched;
    el("file-format").textContent = data.format;
    el("result-info").textContent =
      number(matched) + " matched · " + number(uncertain) + " to review";
    el("copy").disabled = false;
    el("save").disabled = false;
    const notes = [];
    if (data.malformed)
      notes.push(
        "A JSON fragment could not be parsed and was translated as plain text.",
      );
    if (uncertain)
      notes.push(
        "Highlighted references need review. Use a full masked object ID to clarify a missing or ambiguous match.",
      );
    if (!data.rows.length)
      notes.push(
        "No recognizable masked references were found in the pasted text.",
      );
    msg("report-notice", notes.join(" "));
    table();
  }
  function failed(message) {
    stopWorker();
    locked = true;
    busy = false;
    el("map-state").textContent = "Locked";
    el("operation").hidden = true;
    el("unlock-form").hidden = false;
    el("example").disabled = false;
    if (pendingDraft) restoreDraft();
    clearResult();
    msg("map-error", message);
    password.focus();
  }
  function start(op) {
    stopWorker();
    locked = true;
    busy = true;
    clearResult();
    msg("map-error", "");
    el("example").disabled = true;
    el("unlock-form").hidden = true;
    el("operation").hidden = false;
    el("progress").value = 0;
    el("map-state").textContent = "Opening";
    el("progress-label").textContent =
      op === "demo" ? "Opening example…" : "Reading private map…";
    const token = epoch;
    let url;
    try {
      url = URL.createObjectURL(
        new Blob([el("worker-source").textContent], {
          type: "text/javascript",
        }),
      );
      worker = new Worker(url);
    } catch {
      failed(
        "Local processing could not start. Reload the local app in Edge, Chrome or Firefox.",
      );
      return;
    } finally {
      if (url) URL.revokeObjectURL(url);
    }
    worker.onerror = () => {
      if (token !== epoch) return;
      if (locked)
        failed(
          "The local processor stopped. Reopen the map or try a smaller report.",
        );
      else {
        reset();
        msg(
          "map-error",
          "The local processor stopped. Reopen your map to continue.",
        );
      }
    };
    worker.onmessage = ({ data: m }) => {
      if (token !== epoch) return;
      if (m.kind === "progress") {
        el("progress").value = m.percent;
        el("progress-label").textContent = m.label + " · " + m.percent + "%";
      }
      if (m.kind === "problem") {
        if (busy) failed(m.message);
        else if (m.id === revision) {
          clearResult();
          msg("report-notice", m.message);
        }
      }
      if (m.kind === "ready") {
        busy = false;
        locked = false;
        demoMode = !!m.example;
        el("operation").hidden = true;
        el("example").hidden = true;
        el("lock").hidden = false;
        el("session").classList.add("loaded");
        el("map-state").textContent = demoMode
          ? "Example map"
          : m.verified
            ? "ZIP verified"
            : "ZIP unchecked";
        el("lock").textContent = demoMode ? "Use my files" : "Lock & clear";
        el("map-description").textContent = demoMode
          ? "Synthetic directory · 3 example objects"
          : [
              selectedMap.name,
              m.verified ? selectedZip.name : "Map only",
              number(m.count) + " collected objects",
            ].join("  ·  ");
        if (demoMode) source.value = m.sample;
        inventoryChanged(true);
        if (!demoMode) source.focus();
      }
      if (m.kind === "translated" && m.id === revision && !locked)
        showResult(m);
    };
    if (op === "demo") worker.postMessage({ op });
    else
      worker.postMessage({
        op,
        map: selectedMap,
        zip: selectedZip,
        password: password.value,
      });
    password.value = "";
    password.type = "password";
    el("show-pass").textContent = "Show";
    el("show-pass").setAttribute("aria-pressed", "false");
    el("show-pass").setAttribute("aria-label", "Show passphrase");
  }
  mapFile.addEventListener("change", () => {
    selectedMap = mapFile.files[0] || null;
    filesChanged();
  });
  zipFile.addEventListener("change", () => {
    selectedZip = zipFile.files[0] || null;
    filesChanged();
  });
  el("unlock-form").addEventListener("submit", (e) => {
    e.preventDefault();
    if (busy) return;
    if (!selectedMap) {
      msg("map-error", "Choose your private.bhmap first.");
      mapFile.focus();
      return;
    }
    if (!password.value) {
      msg("map-error", "Enter the passphrase used when you created this map.");
      password.focus();
      return;
    }
    start("unlock");
  });
  el("show-pass").addEventListener("click", () => {
    const show = password.type === "password";
    password.type = show ? "text" : "password";
    el("show-pass").textContent = show ? "Hide" : "Show";
    el("show-pass").setAttribute("aria-pressed", String(show));
    el("show-pass").setAttribute(
      "aria-label",
      show ? "Hide passphrase" : "Show passphrase",
    );
  });
  el("example").addEventListener("click", () => {
    const draft = { text: source.value, map: selectedMap, zip: selectedZip };
    reset();
    pendingDraft = draft;
    start("demo");
  });
  function restoreDraft() {
    const draft = pendingDraft;
    reset();
    if (!draft) return;
    source.value = draft.text;
    selectedMap = draft.map;
    selectedZip = draft.zip;
    filesChanged();
    inventoryChanged();
  }
  el("lock").addEventListener("click", () => {
    if (demoMode) restoreDraft();
    else reset();
    mapFile.focus();
  });
  el("cancel").addEventListener("click", () =>
    failed("Opening cancelled. Your map is locked."),
  );
  el("clear").addEventListener("click", () => {
    source.value = "";
    inventoryChanged();
    source.focus();
  });
  source.addEventListener("input", () => inventoryChanged());
  el("report-file").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    e.target.value = "";
    if (!file) return;
    const version = revision,
      session = epoch;
    try {
      if (file.size > MAX_TEXT * 4)
        throw Error("This file is too large. Open the report in sections.");
      const text = await file.text();
      if (version !== revision || session !== epoch) return;
      if (text.length > MAX_TEXT)
        throw Error(
          "This report exceeds four million characters. Open it in sections.",
        );
      source.value = text;
      inventoryChanged(true);
    } catch (error) {
      if (version === revision && session === epoch)
        msg(
          "report-notice",
          error.message || "The report file could not be read.",
        );
    }
  });
  el("review").addEventListener("change", () => {
    page = 0;
    table();
  });
  el("prev").addEventListener("click", () => {
    page--;
    table();
  });
  el("next").addEventListener("click", () => {
    page++;
    table();
  });
  el("copy-prompt").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(AI_PROMPT);
      msg("report-notice", "AI reporting prompt copied.");
    } catch {
      msg("report-notice", AI_PROMPT);
      const range = document.createRange();
      range.selectNodeContents(el("report-notice"));
      const selection = getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      let copied = false;
      try {
        copied = document.execCommand("copy");
      } catch {}
      if (copied) msg("report-notice", "AI reporting prompt copied.");
    }
  });
  el("copy").addEventListener("click", async () => {
    if (!result) return;
    const current = result;
    try {
      await navigator.clipboard.writeText(current.output);
      if (result === current) msg("report-notice", "Original finding copied.");
    } catch {
      if (result !== current) return;
      const range = document.createRange();
      range.selectNodeContents(el("output"));
      const sel = getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
      let copied = false;
      try {
        copied = document.execCommand("copy");
      } catch {}
      msg(
        "report-notice",
        copied
          ? "Original finding copied."
          : "Output selected. Use your browser’s Copy command.",
      );
    }
  });
  el("save").addEventListener("click", () => {
    if (!result) return;
    const json = result.format === "JSON";
    const md = result.format === "Markdown";
    const url = URL.createObjectURL(
      new Blob([result.output], {
        type: json
          ? "application/json;charset=utf-8"
          : "text/plain;charset=utf-8",
      }),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = "resolved-finding." + (json ? "json" : md ? "md" : "txt");
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  document.addEventListener("dragover", (e) => {
    if (e.dataTransfer.types.includes("Files")) e.preventDefault();
  });
  document.addEventListener("drop", (e) => {
    if (e.dataTransfer.types.includes("Files")) e.preventDefault();
  });
  const session = el("session");
  session.addEventListener("dragover", (e) => {
    if (locked && !busy && e.dataTransfer.types.includes("Files")) {
      e.preventDefault();
      session.classList.add("drag");
    }
  });
  session.addEventListener("dragleave", (e) => {
    if (!session.contains(e.relatedTarget)) session.classList.remove("drag");
  });
  session.addEventListener("drop", (e) => {
    e.preventDefault();
    session.classList.remove("drag");
    if (!locked || busy) return;
    const files = Array.from(e.dataTransfer.files),
      maps = files.filter((f) => /\.bhmap$/i.test(f.name)),
      zips = files.filter((f) => /\.zip$/i.test(f.name));
    if (
      !files.length ||
      maps.length + zips.length !== files.length ||
      maps.length > 1 ||
      zips.length > 1
    ) {
      msg(
        "map-error",
        "Drop one private.bhmap and, optionally, its matching ZIP.",
      );
      return;
    }
    if (maps.length) {
      selectedMap = maps[0];
      mapFile.value = "";
    }
    if (zips.length) {
      selectedZip = zips[0];
      zipFile.value = "";
    }
    filesChanged();
  });
  window.addEventListener("pagehide", () => reset());
  reset();
})();
