/* Interactive canvas view. All labels are drawn as text and remain local. */
const graphView = (() => {
  const get = (id) => document.getElementById(id);
  const canvas = get("graph-canvas"),
    ctx = canvas.getContext("2d");
  let graph = { nodes: [], edges: [] },
    positions = [],
    naturalPositions = [],
    original = true;
  let scale = 1,
    offset = { x: 0, y: 0 },
    selection = -1,
    pointer = null;
  let width = 900,
    height = 400,
    query = "";
  const nodeWidth = 210,
    nodeHeight = 68;
  function label(node) {
    return original ? node.original : node.masked;
  }
  function wrap(text, max) {
    let value = text;
    while (value.length > 1 && ctx.measureText(value).width > max)
      value = value.slice(0, -1);
    return value.length < text.length ? value + "…" : value;
  }
  function draw() {
    const ratio = window.devicePixelRatio || 1;
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.fillStyle = "#171918";
    ctx.fillRect(0, 0, width, height);
    ctx.fillStyle = "#353a36";
    const grid = 26 * scale;
    for (let x = ((offset.x % grid) + grid) % grid; x < width; x += grid)
      for (let y = ((offset.y % grid) + grid) % grid; y < height; y += grid)
        ctx.fillRect(x, y, 1, 1);
    if (!graph.nodes.length) {
      ctx.fillStyle = "#777d73";
      ctx.font = '14px "Mono", monospace';
      ctx.textAlign = "center";
      ctx.fillText(
        "YOUR FINDING BECOMES THE GRAPH.",
        width / 2,
        height / 2 - 12,
      );
      ctx.fillStyle = "#b8bbae";
      ctx.font = '12px "Sans", sans-serif';
      ctx.fillText(
        "Unlock a map or try the example to begin.",
        width / 2,
        height / 2 + 14,
      );
      return;
    }
    ctx.translate(offset.x, offset.y);
    ctx.scale(scale, scale);
    for (const edge of graph.edges) {
      const a = positions[edge.source],
        b = positions[edge.target];
      ctx.strokeStyle = "#a6ae9b";
      ctx.fillStyle = "#a6ae9b";
      ctx.lineWidth = 1.5;
      let sx = a.x + nodeWidth / 2,
        sy = a.y,
        tx = b.x - nodeWidth / 2,
        ty = b.y;
      if (edge.source === edge.target) {
        ctx.beginPath();
        ctx.moveTo(a.x - 35, a.y - nodeHeight / 2);
        ctx.bezierCurveTo(
          a.x - 80,
          a.y - 100,
          a.x + 80,
          a.y - 100,
          a.x + 35,
          a.y - nodeHeight / 2,
        );
        ctx.stroke();
        sx = a.x + 50;
        sy = a.y - 65;
        tx = a.x + 35;
        ty = a.y - nodeHeight / 2;
      } else {
        const dx = b.x - a.x,
          dy = b.y - a.y;
        const factor = Math.max(
          Math.abs(dx) / (nodeWidth / 2 + 9),
          Math.abs(dy) / (nodeHeight / 2 + 9),
        );
        if (factor > 0) {
          sx = a.x + dx / factor;
          sy = a.y + dy / factor;
          tx = b.x - dx / factor;
          ty = b.y - dy / factor;
        }
        ctx.beginPath();
        ctx.moveTo(sx, sy);
        ctx.lineTo(tx, ty);
        ctx.stroke();
      }
      const angle = Math.atan2(ty - sy, tx - sx);
      ctx.beginPath();
      ctx.moveTo(tx, ty);
      ctx.lineTo(
        tx - 10 * Math.cos(angle - 0.4),
        ty - 10 * Math.sin(angle - 0.4),
      );
      ctx.lineTo(
        tx - 10 * Math.cos(angle + 0.4),
        ty - 10 * Math.sin(angle + 0.4),
      );
      ctx.closePath();
      ctx.fill();
      const mx = edge.source === edge.target ? a.x : (sx + tx) / 2,
        my = edge.source === edge.target ? a.y - 80 : (sy + ty) / 2;
      ctx.font = '11px "Mono", monospace';
      ctx.textAlign = "center";
      const text = wrap(edge.label, 150),
        tw = ctx.measureText(text).width;
      ctx.fillStyle = "#171918";
      ctx.fillRect(mx - tw / 2 - 7, my - 10, tw + 14, 21);
      ctx.fillStyle = "#c2d0b1";
      ctx.fillText(text, mx, my + 4);
    }
    graph.nodes.forEach((node, i) => {
      const p = positions[i],
        active = i === selection,
        matches =
          !query ||
          [node.masked, node.original, node.maskedId, node.originalId].some(
            (s) => s.toLowerCase().includes(query),
          );
      ctx.globalAlpha = matches ? 1 : 0.22;
      ctx.fillStyle = active ? "#ff6336" : "#232722";
      ctx.fillRect(
        p.x - nodeWidth / 2 + 4,
        p.y - nodeHeight / 2 + 4,
        nodeWidth,
        nodeHeight,
      );
      ctx.fillStyle = active ? "#f0f1df" : "#252a25";
      ctx.fillRect(
        p.x - nodeWidth / 2,
        p.y - nodeHeight / 2,
        nodeWidth,
        nodeHeight,
      );
      ctx.strokeStyle = node.status === "Matched" ? "#d8ff75" : "#ffb059";
      ctx.lineWidth = active ? 3 : 1;
      ctx.strokeRect(
        p.x - nodeWidth / 2,
        p.y - nodeHeight / 2,
        nodeWidth,
        nodeHeight,
      );
      ctx.fillStyle = active ? "#33392d" : "#d8ff75";
      ctx.font = '10px "Mono", monospace';
      ctx.textAlign = "left";
      ctx.fillText(
        node.type.toUpperCase() +
          (node.status === "Matched" ? "" : " / REVIEW"),
        p.x - nodeWidth / 2 + 12,
        p.y - 13,
      );
      ctx.font = 'bold 12px "Sans", sans-serif';
      ctx.fillStyle = active ? "#141713" : "#f0f1df";
      ctx.fillText(
        wrap(label(node), nodeWidth - 30),
        p.x - nodeWidth / 2 + 12,
        p.y + 9,
      );
      ctx.font = '9px "Mono", monospace';
      ctx.fillStyle = active ? "#565c50" : "#a7ad9e";
      ctx.fillText(
        wrap(
          original
            ? node.originalId || "Original ID unavailable"
            : node.maskedId,
          nodeWidth - 28,
        ),
        p.x - nodeWidth / 2 + 12,
        p.y + 24,
      );
      ctx.globalAlpha = 1;
    });
    get("zoom-value").textContent = Math.round(scale * 100) + "%";
  }
  function fit() {
    if (!positions.length) {
      scale = 1;
      offset = { x: 0, y: 0 };
      draw();
      return;
    }
    const xs = positions.map((p) => p.x),
      ys = positions.map((p) => p.y);
    const minX = Math.min(...xs) - nodeWidth / 2 - 30,
      maxX = Math.max(...xs) + nodeWidth / 2 + 30;
    const minY = Math.min(...ys) - 100,
      maxY = Math.max(...ys) + nodeHeight / 2 + 30;
    scale = Math.min(1.4, width / (maxX - minX), height / (maxY - minY));
    offset = {
      x: width / 2 - ((maxX + minX) / 2) * scale,
      y: height / 2 - ((maxY + minY) / 2) * scale,
    };
    draw();
  }
  function orient() {
    positions = naturalPositions.map((p) =>
      width < 600 ? { x: p.y * 2.2, y: p.x * 0.55 } : { ...p },
    );
  }
  function resize() {
    const box = canvas.getBoundingClientRect();
    width = box.width;
    height = box.height;
    const d = window.devicePixelRatio || 1;
    canvas.width = Math.round(width * d);
    canvas.height = Math.round(height * d);
    orient();
    fit();
  }
  function details() {
    const node = graph.nodes[selection];
    get("node-details").hidden = !node;
    get("node-hint").hidden = !!node;
    if (!node) {
      for (const id of [
        "detail-name",
        "detail-masked",
        "detail-original",
        "detail-id",
        "detail-status",
      ])
        get(id).textContent = "";
      get("copy-node").disabled = true;
      return;
    }
    for (const [id, value] of [
      ["detail-name", label(node)],
      ["detail-masked", node.masked],
      ["detail-original", node.original],
      ["detail-id", node.originalId || "Unavailable in map"],
      ["detail-status", node.status],
    ])
      get(id).textContent = value;
    get("copy-node").disabled = !node.originalId;
  }
  function set(data) {
    graph = data || { nodes: [], edges: [] };
    selection = -1;
    query = "";
    get("graph-search").value = "";
    const levels = new Array(graph.nodes.length).fill(0),
      incoming = new Array(graph.nodes.length).fill(0);
    const adjacent = graph.nodes.map(() => []);
    graph.edges.forEach((e) => {
      incoming[e.target]++;
      adjacent[e.source].push(e.target);
    });
    const queue = graph.nodes.filter((n) => !incoming[n.id]).map((n) => n.id);
    for (let i = 0; i < queue.length; i++)
      for (const target of adjacent[queue[i]]) {
        levels[target] = Math.max(levels[target], levels[queue[i]] + 1);
        if (--incoming[target] === 0) queue.push(target);
      }
    const groups = new Map();
    levels.forEach((level, i) => {
      if (!groups.has(level)) groups.set(level, []);
      groups.get(level).push(i);
    });
    positions = graph.nodes.map(() => ({ x: 0, y: 0 }));
    for (const [level, ids] of groups)
      ids.forEach((id, j) => {
        positions[id] = { x: level * 330, y: (j - (ids.length - 1) / 2) * 112 };
      });
    naturalPositions = positions;
    orient();
    get("graph-count").textContent =
      graph.nodes.length + " NODES / " + graph.edges.length + " RELATIONSHIPS";
    get("graph-message").textContent = graph.omitted
      ? "Showing the first 150 identities. Split the report to inspect the remaining references."
      : graph.nodes.length && !graph.edges.length
        ? "Identities found. Add explicit labeled arrows or JSON edges to connect them."
        : "Relationships come from the supplied report.";
    get("graph-export").disabled = !graph.nodes.length;
    details();
    fit();
  }
  function zoom(factor, x = width / 2, y = height / 2) {
    const next = Math.max(0.08, Math.min(3, scale * factor));
    offset = {
      x: x - ((x - offset.x) * next) / scale,
      y: y - ((y - offset.y) * next) / scale,
    };
    scale = next;
    draw();
  }
  canvas.addEventListener(
    "wheel",
    (e) => {
      e.preventDefault();
      const r = canvas.getBoundingClientRect();
      zoom(
        e.deltaY < 0 ? 1.12 : 1 / 1.12,
        e.clientX - r.left,
        e.clientY - r.top,
      );
    },
    { passive: false },
  );
  canvas.addEventListener("pointerdown", (e) => {
    pointer = {
      x: e.clientX,
      y: e.clientY,
      startX: e.clientX,
      startY: e.clientY,
    };
    canvas.setPointerCapture(e.pointerId);
  });
  canvas.addEventListener("pointermove", (e) => {
    if (!pointer) return;
    offset.x += e.clientX - pointer.x;
    offset.y += e.clientY - pointer.y;
    pointer.x = e.clientX;
    pointer.y = e.clientY;
    draw();
  });
  canvas.addEventListener("pointerup", (e) => {
    if (!pointer) return;
    const click =
      Math.hypot(e.clientX - pointer.startX, e.clientY - pointer.startY) < 5;
    pointer = null;
    if (!click) return;
    const r = canvas.getBoundingClientRect(),
      x = (e.clientX - r.left - offset.x) / scale,
      y = (e.clientY - r.top - offset.y) / scale;
    selection = positions.findIndex(
      (p) =>
        Math.abs(p.x - x) <= nodeWidth / 2 &&
        Math.abs(p.y - y) <= nodeHeight / 2,
    );
    details();
    draw();
  });
  canvas.addEventListener("pointercancel", () => (pointer = null));
  get("graph-original").addEventListener("click", () => {
    original = true;
    get("graph-original").setAttribute("aria-pressed", "true");
    get("graph-masked").setAttribute("aria-pressed", "false");
    details();
    draw();
  });
  get("graph-masked").addEventListener("click", () => {
    original = false;
    get("graph-original").setAttribute("aria-pressed", "false");
    get("graph-masked").setAttribute("aria-pressed", "true");
    details();
    draw();
  });
  get("graph-search").addEventListener("input", (e) => {
    query = e.target.value.toLowerCase();
    draw();
  });
  get("zoom-in").addEventListener("click", () => zoom(1.25));
  get("zoom-out").addEventListener("click", () => zoom(0.8));
  get("graph-fit").addEventListener("click", fit);
  get("graph-export").addEventListener("click", () =>
    canvas.toBlob((blob) => {
      if (!blob) return;
      const a = document.createElement("a"),
        url = URL.createObjectURL(blob);
      a.href = url;
      a.download =
        "bhmask-" + (original ? "original" : "masked") + "-graph.png";
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }),
  );
  get("copy-node").addEventListener("click", async () => {
    const n = graph.nodes[selection];
    if (!n?.originalId) return;
    try {
      await navigator.clipboard.writeText(n.originalId);
      get("detail-status").textContent = "Object ID copied";
    } catch {
      get("detail-status").textContent = "Select and copy the object ID below.";
    }
  });
  canvas.addEventListener("keydown", (e) => {
    if (!graph.nodes.length) return;
    if (["ArrowRight", "ArrowLeft", "Enter"].includes(e.key)) {
      e.preventDefault();
      selection =
        (Math.max(-1, selection) +
          (e.key === "ArrowLeft" ? graph.nodes.length - 1 : 1)) %
        graph.nodes.length;
      details();
      draw();
    }
  });
  new ResizeObserver(resize).observe(canvas);
  document.fonts.ready.then(draw);
  return { set };
})();
