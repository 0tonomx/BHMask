// Text supplied by the analyst stays literal. Match complete mapped tokens at
// their boundaries, including repeated nodes and paths written in reverse.
const HEAD = /^[a-z0-9_]+(?:-[a-z0-9_]+)*/i;
const NODE_ALIAS =
  /^(?:user|group|pc|computer|domain|ou|gpo|container|site|siteserver|sitesubnet|certtemplate|enterpriseca|rootca|aiaca|ntauthstore|issuancepolicy)-[a-f0-9]{2,}$/i;
const NODE_PREFIX =
  /^(?:user|group|pc|computer|domain|ou|gpo|container|site|siteserver|sitesubnet|certtemplate|enterpriseca|rootca|aiaca|ntauthstore|issuancepolicy)$/i;
const GUID_TEXT = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const SID_TEXT = /^s-\d+-\d+(?:-\d+)+$/i;

function originalReference(alias, source) {
  if (source.startsWith("name/")) {
    const split = source.indexOf("/", 5);
    if (split > 5)
      return {
        test_id: alias,
        type: source.slice(5, split),
        original_name: source.slice(split + 1),
      };
  }
  return { test_id: alias, type: "Reference", original_id: source };
}

function createIndex(data) {
  const aliases = new Map();
  const lengths = new Map();
  const byId = new Map();
  const text = (v) => typeof v === "string" && v.length > 0;
  const key = (v) => v.toLowerCase();
  function register(value, record, form) {
    if (!text(value)) return;
    if (
      form === "id" &&
      value[0] === "{" &&
      value.endsWith("}") &&
      GUID_TEXT.test(value.slice(1, -1))
    ) {
      value = value.slice(1, -1);
    }
    const token = key(value);
    const head = token.match(HEAD)?.[0];
    if (!head) return;
    let entry = aliases.get(token);
    if (!entry) {
      entry = { form, records: new Map() };
      aliases.set(token, entry);
      if (!lengths.has(head)) lengths.set(head, new Set());
      lengths.get(head).add(value.length);
    }
    if (form === "id") entry.form = "id";
    if (form === "name" && entry.form === "short") entry.form = "name";
    entry.records.set(record.signature, record);
  }
  function recordFrom(raw) {
    const r = {};
    for (const field of [
      "test_id",
      "test_name",
      "type",
      "original_id",
      "original_name",
    ]) {
      if (raw[field] != null && typeof raw[field] !== "string")
        throw Error("Invalid identity record in this map.");
      r[field] = raw[field] || "";
    }
    if (!r.test_id || (!r.original_id && !r.original_name))
      throw Error("An identity record has no usable original name or ID.");
    r.signature = JSON.stringify([
      key(r.test_id),
      key(r.original_id),
      key(r.original_name),
    ]);
    return r;
  }
  for (const obj of data.objects) {
    if (!obj || typeof obj !== "object")
      throw Error("Invalid identity record in this map.");
    const r = recordFrom(obj);
    byId.set(key(r.test_id), true);
    register(r.test_id, r, "id");
    register(r.test_name, r, "name");
    const short = r.test_name.split(/[@.]/, 1)[0];
    if (short !== r.test_name && NODE_ALIAS.test(short))
      register(short, r, "short");
  }
  const count = byId.size;
  for (const [alias, source] of Object.entries(data.references)) {
    if (!text(source) || !alias)
      throw Error("Invalid reference entry in this map.");
    if (!byId.has(key(alias)))
      register(alias, recordFrom(originalReference(alias, source)), "id");
  }
  for (const [head, lens] of lengths)
    lengths.set(
      head,
      [...lens].sort((a, b) => b - a),
    );
  return { aliases, lengths, count };
}

function leftBoundary(s, i) {
  if (!i) return true;
  const c = s[i - 1];
  if (c === "-") return i >= 2 && (s[i - 2] === "<" || s[i - 2] === "]");
  return !/[a-z0-9_@.$…]/i.test(c);
}
function rightBoundary(s, i) {
  if (i === s.length) return true;
  const c = s[i];
  if (c === ".") return !/[a-z0-9_.…-]/i.test(s[i + 1] || "");
  if (c === "-") return s[i + 1] === ">" || s[i + 1] === "[";
  return !/[a-z0-9_@$…]/i.test(c);
}
function looksMasked(word, source, end) {
  if (
    NODE_ALIAS.test(word) ||
    SID_TEXT.test(word) ||
    GUID_TEXT.test(word) ||
    (/^d[a-f0-9]{8}$/i.test(word) && source[end] === ".")
  )
    return true;
  const [prefix, suffix] = word.split("-", 2);
  if (!NODE_PREFIX.test(prefix)) return false;
  if (suffix && /^[A-Z0-9_]+$/.test(suffix)) return true;
  return /^-?(?:\.{2,}|…)/.test(source.slice(end, end + 4));
}
function unknownEnd(s, start) {
  let i = start;
  while (i < s.length && /[a-z0-9_@.$…+-]/i.test(s[i])) {
    if (s[i] === "-" && (s[i + 1] === ">" || s[i + 1] === "[")) break;
    i++;
  }
  if (s[i - 1] === "." && s[i - 2] !== ".") i--;
  return i;
}

function translateFinding(index, source) {
  const seen = new Map();
  const chunks = [],
    marks = [];
  let position = 0,
    format = "Text",
    malformed = false;
  function emit(value, state) {
    if (!value) return;
    chunks.push(value);
    if (state && marks.length < 2500)
      marks.push([position, position + value.length, state]);
    position += value.length;
  }
  function scalar(input, jsonMode) {
    const pieces = [],
      words = /[a-z0-9_]+(?:-[a-z0-9_]+)*/gi;
    let word,
      last = 0;
    while ((word = words.exec(input))) {
      let start = word.index;
      if (!leftBoundary(input, start)) continue;
      const head = word[0].toLowerCase();
      let match, end;
      for (const length of index.lengths.get(head) || []) {
        const stop = start + length;
        if (stop > input.length || !rightBoundary(input, stop)) continue;
        match = index.aliases.get(input.slice(start, stop).toLowerCase());
        if (match) {
          end = stop;
          break;
        }
      }
      if (!match) {
        if (!looksMasked(word[0], input, words.lastIndex)) continue;
        end = unknownEnd(input, start);
      }
      if (
        GUID_TEXT.test(head) &&
        input[start - 1] === "{" &&
        input[end] === "}"
      ) {
        if (!leftBoundary(input, start - 1) || !rightBoundary(input, end + 1))
          continue;
        start--;
        end++;
      }
      const token = input.slice(start, end),
        key = token.toLowerCase();
      let row = seen.get(key);
      if (!row) {
        const candidates = match ? Array.from(match.records.values()) : [];
        row = {
          token,
          form: match?.form || "",
          occurrences: 0,
          candidateCount: candidates.length,
          status: !candidates.length
            ? "Unmatched"
            : candidates.length > 1
              ? "Ambiguous"
              : "Matched",
          candidates: candidates
            .slice(0, 12)
            .map(({ signature, ...record }) => record),
        };
        seen.set(key, row);
      }
      row.occurrences++;
      let value = token,
        state = "review";
      if (row.status === "Matched") {
        const rec = row.candidates[0];
        if (jsonMode && row.form === "id" && !rec.original_id) {
          row.nameOnly = true; // Retain the reference instead of putting a name in an ID field.
        } else {
          value =
            jsonMode && row.form === "id"
              ? rec.original_id
              : rec.original_name || rec.original_id;
          state = "match";
        }
      }
      if (start > last) pieces.push([input.slice(last, start), null]);
      pieces.push([value, state]);
      last = end;
      words.lastIndex = end;
    }
    if (last < input.length) pieces.push([input.slice(last), null]);
    return pieces;
  }
  function prose(s) {
    for (const [value, state] of scalar(s, false)) emit(value, state);
  }
  function json(s) {
    try {
      JSON.parse(s);
    } catch {
      return false;
    }
    // Transform only string literals. Numeric precision, whitespace and field
    // order (including arrays and node-ID dictionary keys) survive verbatim.
    let pos = 0;
    const scopes = [];
    for (const m of s.matchAll(/"(?:\\.|[^"\\])*"|[{}\[\]]/g)) {
      if (m[0] === "{") {
        scopes.push(new Map());
        continue;
      }
      if (m[0] === "[") {
        scopes.push(null);
        continue;
      }
      if (m[0] === "}" || m[0] === "]") {
        scopes.pop();
        continue;
      }
      emit(s.slice(pos, m.index));
      const literal = m[0],
        decoded = JSON.parse(literal);
      const pieces = scalar(decoded, true);
      const converted = pieces.map((p) => p[0]).join("");
      const keys = scopes[scopes.length - 1];
      let after = m.index + literal.length;
      while (after < s.length && /[ \t\r\n]/.test(s[after])) after++;
      if (keys && s[after] === ":") {
        if (keys.has(converted) && keys.get(converted) !== decoded)
          throw Error(
            "Two JSON keys would resolve to the same value. Keep each node in a separate array entry to preserve both.",
          );
        keys.set(converted, decoded);
      }
      const state = pieces.some((p) => p[1] === "review")
        ? "review"
        : pieces.some((p) => p[1])
          ? "match"
          : null;
      emit(converted === decoded ? literal : JSON.stringify(converted), state);
      pos = m.index + literal.length;
    }
    emit(s.slice(pos));
    return true;
  }
  if (/^\s*[\[{]/.test(source) && json(source)) {
    format = "JSON";
  } else {
    const blocks =
      /(^[ \t]*(\x60{3,}|~{3,})json[ \t]*\r?\n)([\s\S]*?)(\r?\n[ \t]*\2[ \t]*(?=\r?$))/gim;
    let last = 0;
    for (const m of source.matchAll(blocks)) {
      format = "Markdown";
      prose(source.slice(last, m.index));
      emit(m[1]);
      if (!json(m[3])) {
        malformed = true;
        prose(m[3]);
      }
      emit(m[4]);
      last = m.index + m[0].length;
    }
    if (!last && /^\s*(?:\{|\[\s*[\[{"\d])/.test(source)) malformed = true;
    prose(source.slice(last));
  }
  return {
    output: chunks.join(""),
    marks,
    rows: Array.from(seen.values()),
    format,
    malformed,
  };
}
