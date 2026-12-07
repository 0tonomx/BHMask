/* Draw only relationships explicitly present in the supplied report. */
function findingGraph(source, rows) {
  const nodes = [],
    edges = [],
    aliases = new Map(),
    identities = new Map(),
    edgeKeys = new Set();
  let omitted = 0;
  for (const row of rows) {
    const record = row.status === "Matched" ? row.candidates[0] : null;
    const key = record ? record.test_id.toLowerCase() : row.token.toLowerCase();
    let id = identities.get(key);
    if (id === undefined) {
      if (nodes.length >= 150) {
        omitted++;
        continue;
      }
      id = nodes.length;
      identities.set(key, id);
      nodes.push({
        id,
        masked: record?.test_name || row.token,
        original: record?.original_name || record?.original_id || row.token,
        maskedId: record?.test_id || row.token,
        originalId: record?.original_id || "",
        type: record?.type || "Unresolved",
        status: row.status,
      });
    }
    for (const value of [row.token, record?.test_id, record?.test_name]) {
      if (value) aliases.set(value.toLowerCase(), id);
    }
  }
  const endpoint = (value) => {
    if (typeof value === "string") return aliases.get(value.toLowerCase());
    if (value && typeof value === "object")
      return endpoint(value.ObjectIdentifier ?? value.id ?? value.name);
    return undefined;
  };
  function edge(from, to, label) {
    if (
      from === undefined ||
      to === undefined ||
      typeof label !== "string" ||
      !label.trim()
    )
      return;
    const key = JSON.stringify([from, to, label]);
    if (!edgeKeys.has(key)) {
      edgeKeys.add(key);
      edges.push({ source: from, target: to, label });
    }
  }
  function parseJSON(text) {
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      return false;
    }
    const pending = [data];
    while (pending.length) {
      const item = pending.pop();
      if (!item || typeof item !== "object") continue;
      if (!Array.isArray(item)) {
        edge(
          endpoint(item.source),
          endpoint(item.target),
          item.type ?? item.label ?? item.relationship,
        );
      }
      for (const value of Object.values(item))
        if (value && typeof value === "object") pending.push(value);
    }
    return true;
  }
  if (!parseJSON(source)) {
    for (const block of source.matchAll(
      /(?:```|~~~)json\s*\n([\s\S]*?)(?:```|~~~)/gi,
    ))
      parseJSON(block[1]);
    const tokens = rows
      .filter((r) => aliases.has(r.token.toLowerCase()))
      .map((r) => r.token)
      .sort((a, b) => b.length - a.length);
    if (tokens.length) {
      const escape = (value) => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const pattern = new RegExp(tokens.map(escape).join("|"), "gi");
      let previous;
      for (const hit of source.matchAll(pattern)) {
        if (
          !leftBoundary(source, hit.index) ||
          !rightBoundary(source, hit.index + hit[0].length)
        )
          continue;
        if (previous) {
          const gap = source
            .slice(previous.index + previous[0].length, hit.index)
            .trim();
          const forward = gap.match(
            /^(?:[-─└├│\s]*)\[?([A-Za-z][A-Za-z0-9_]*)\]?(?:[-─\s]*)(?:>|→)\s*$/,
          );
          const reverse = gap.match(
            /^(?:<|←)[-─\s]*\[?([A-Za-z][A-Za-z0-9_]*)\]?[-─\s]*$/,
          );
          if (forward)
            edge(endpoint(previous[0]), endpoint(hit[0]), forward[1]);
          if (reverse)
            edge(endpoint(hit[0]), endpoint(previous[0]), reverse[1]);
        }
        previous = hit;
      }
    }
  }
  return { nodes, edges, omitted };
}
