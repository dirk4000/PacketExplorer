// Network intelligence: independent, read-only aggregation of the selected model scope.
let topoModel = null,
  topoGrid = null,
  topoRows = [],
  topoSelection = null,
  topoBase = "",
  topoRun = 0,
  topoAlias = {};
try {
  topoAlias = JSON.parse(localStorage.getItem("packetscope.topology.aliases.v1") || "{}") || {};
} catch {}
const topoName = (n) =>
  typeof topoAlias[n.key] === "string" && topoAlias[n.key].trim()
    ? topoAlias[n.key].trim()
    : n.addr;
const topoList = (s) =>
  [...s].sort((a, b) => String(a).localeCompare(String(b), "en", { numeric: true })).join(", ");
const topoTime = (t) => (Number.isFinite(t) ? new Date(t * 1000).toISOString() : "—");
const topoSvg = (tag, attrs = {}, text) => {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) {
    e.setAttribute(k, v);
  }
  if (text !== undefined) {
    e.textContent = text;
  }
  return e;
};
function topoSelect(r) {
  topoSelection = r || null;
  $("topoFilter").disabled = !r;
  $("topoAlias").disabled = !r || r.type !== "node";
  const el = $("topoDetail");
  el.replaceChildren();
  if (!r) {
    el.textContent = "Select an endpoint or a directed link to inspect its observed traffic.";
    return;
  }
  const title =
    r.type === "node"
      ? topoName(r.raw)
      : topoName(topoModel.nodes.get(r.raw.a)) + " → " + topoName(topoModel.nodes.get(r.raw.b));
  el.append(node("strong", { text: title }));
  for (const [k, v] of [
    ["Packets", fmt(r.raw.packets)],
    ["Frame bytes", fmt(r.raw.bytes)],
    [
      "Average bit/s (scope)",
      topoModel.duration > 0 ? fmt(Math.round((r.raw.bytes * 8) / topoModel.duration)) : "—",
    ],
    ["Protocols", topoList(r.raw.protocols)],
    ["VLANs", topoList(r.raw.vlans)],
    ["ComIDs", topoList(r.raw.comids)],
    ["Captures", [...r.raw.files].map((i) => captures[i]?.name ?? i).join(", ")],
    ["First observed (UTC)", topoTime(r.raw.first)],
    ["Last observed (UTC)", topoTime(r.raw.last)],
    ...(r.type === "node"
      ? [
          ["MAC observations", topoList(r.raw.macs)],
          ["TX / RX", fmt(r.raw.tx) + " / " + fmt(r.raw.rx)],
          ["Interfaces", topoList(r.raw.interfaces)],
        ]
      : []),
  ]) {
    el.append(
      node(
        "div",
        { class: "topoFact" },
        node("span", { text: k }),
        node("span", { text: v || "—" })
      )
    );
  }
  topoDraw();
}
function topoMatches(r) {
  const terms = $("topoSearch").value.toLowerCase().trim().split(/\s+/).filter(Boolean);
  return terms.every((q) => r.search.includes(q));
}
function topoRecords() {
  const nodes = [...topoModel.nodes.values()],
    edges = [...topoModel.edges.values()];
  return {
    nodes: nodes.map((n, i) => ({
      recid: i + 1,
      type: "node",
      raw: n,
      name: topoName(n),
      address: n.addr,
      category: n.category,
      macs: topoList(n.macs),
      vlans: topoList(n.vlans),
      protocols: topoList(n.protocols),
      comids: topoList(n.comids),
      packets: n.packets,
      bytes: n.bytes,
      tx: n.tx,
      rx: n.rx,
      search: [
        topoName(n),
        n.addr,
        n.category,
        topoList(n.macs),
        topoList(n.vlans),
        topoList(n.protocols),
        topoList(n.comids),
      ]
        .join(" ")
        .toLowerCase(),
    })),
    edges: edges.map((e, i) => {
      const a = topoModel.nodes.get(e.a),
        b = topoModel.nodes.get(e.b);
      return {
        recid: i + 1,
        type: "edge",
        raw: e,
        source: topoName(a),
        destination: topoName(b),
        sourceAddress: a.addr,
        destinationAddress: b.addr,
        packets: e.packets,
        bytes: e.bytes,
        bandwidth: topoModel.duration > 0 ? Math.round((e.bytes * 8) / topoModel.duration) : null,
        protocols: topoList(e.protocols),
        vlans: topoList(e.vlans),
        comids: topoList(e.comids),
        search: [
          topoName(a),
          topoName(b),
          a.addr,
          b.addr,
          topoList(e.protocols),
          topoList(e.vlans),
          topoList(e.comids),
        ]
          .join(" ")
          .toLowerCase(),
      };
    }),
  };
}
function topoViewport(width, height, mobile) {
  if (!mobile || !(width > 0 && height > 0)) {
    return { w: 920, h: 530 };
  }
  const aspect = width / height;
  if (aspect >= 1) {
    return {
      w: Math.round(Math.max(440, Math.min(920, 380 * aspect))),
      h: 380,
    };
  }
  return { w: 440, h: Math.round(Math.max(440, Math.min(950, 440 / aspect))) };
}
// Keep the logical topology separate from the visible camera. Expand the layout
// until endpoint rectangles have clearance, instead of squeezing them into a phone screen.
function topoLayout(rows, center, base, mobile) {
  const ring = rows.filter((r) => r !== center),
    n = ring.length,
    angles = ring.map((r, i) =>
      n === 2
        ? mobile
          ? -Math.PI / 2 + i * Math.PI
          : i * Math.PI
        : -Math.PI / 2 + (2 * Math.PI * i) / Math.max(1, n)
    );
  const uv = angles.map((a) => ({ x: Math.cos(a), y: Math.sin(a) }));
  if (n === 1 && !center) {
    uv[0] = { x: 0, y: 0 };
  }
  if (center) {
    uv.push({ x: 0, y: 0 });
  }
  let rx = base.w / 2 - 80,
    ry = base.h / 2 - 85,
    scale = 1;
  for (let i = 0; i < uv.length; i++) {
    for (let j = i + 1; j < uv.length; j++) {
      const separation = Math.max(
        (Math.abs(uv[i].x - uv[j].x) * rx) / 142,
        (Math.abs(uv[i].y - uv[j].y) * ry) / 78
      );
      if (separation > 0) {
        scale = Math.max(scale, 1 / separation);
      }
    }
  }
  // Some extra breathing room for directed labels in larger networks.
  if (n >= 6) {
    scale = Math.max(scale, 1 + Math.min(0.6, (n - 5) * 0.045));
  }
  rx *= scale;
  ry *= scale;
  const w = Math.ceil(2 * (rx + 80)),
    h = Math.ceil(2 * (ry + 85)),
    cx = w / 2,
    cy = h / 2,
    positions = new Map();
  if (center) {
    positions.set(center.raw.key, { x: cx, y: cy, r: center });
  }
  ring.forEach((r, i) =>
    positions.set(r.raw.key, { x: cx + rx * uv[i].x, y: cy + ry * uv[i].y, r })
  );
  return { w, h, positions, cx, cy };
}
function topoCameraApply(svg) {
  const c = svg.topoCamera;
  if (!c) {
    return;
  }
  const w = c.fitW / c.zoom,
    h = c.fitH / c.zoom;
  const bound = (x, extent, span) =>
    span >= extent ? (extent - span) / 2 : Math.max(0, Math.min(extent - span, x));
  c.x = bound(c.x, c.worldW, w);
  c.y = bound(c.y, c.worldH, h);
  c.w = w;
  c.h = h;
  svg.setAttribute("viewBox", `${c.x} ${c.y} ${w} ${h}`);
  const label = $("topoZoomLevel");
  if (label) {
    label.textContent = Math.round(c.zoom * 100) + "%";
  }
  const out = $("topoZoomOut"),
    plus = $("topoZoomIn");
  if (out) {
    out.disabled = c.zoom <= 1.001;
  }
  if (plus) {
    plus.disabled = c.zoom >= 8 - 0.001;
  }
}
function topoCameraConfigure(svg, base, world, mobile) {
  const size = svg.topoLastSize,
    aspect =
      svg.clientWidth > 0 && svg.clientHeight > 0
        ? svg.clientWidth / svg.clientHeight
        : size
          ? size.w / size.h
          : base.w / base.h,
    fitW = Math.max(world.w, world.h * aspect),
    fitH = fitW / aspect;
  const old = svg.topoCamera;
  if (
    old &&
    old.worldW === world.w &&
    old.worldH === world.h &&
    Math.abs(old.fitW - fitW) < 0.01 &&
    Math.abs(old.fitH - fitH) < 0.01 &&
    old.mobile === mobile
  ) {
    topoCameraApply(svg);
    return;
  }
  const zoom = old?.interacted
    ? old.zoom
    : mobile
      ? Math.max(1, Math.min(3, fitW / base.w, fitH / base.h))
      : 1;
  const cx = old?.interacted ? ((old.x + old.w / 2) / old.worldW) * world.w : world.cx,
    cy = old?.interacted ? ((old.y + old.h / 2) / old.worldH) * world.h : world.cy;
  svg.topoCamera = {
    worldW: world.w,
    worldH: world.h,
    fitW,
    fitH,
    zoom,
    x: cx - fitW / zoom / 2,
    y: cy - fitH / zoom / 2,
    interacted: !!old?.interacted,
    mobile,
  };
  topoCameraApply(svg);
}
function topoCameraMove(svg, from, to, factor = 1) {
  const c = svg.topoCamera;
  if (!c) {
    return;
  }
  const zoom = Math.min(8, Math.max(1, c.zoom * factor)),
    nw = c.fitW / zoom,
    nh = c.fitH / zoom;
  c.x = c.x + c.w * from.x - nw * to.x;
  c.y = c.y + c.h * from.y - nh * to.y;
  c.zoom = zoom;
  c.interacted = true;
  topoCameraApply(svg);
}
function topoCameraFit(svg) {
  const c = svg.topoCamera;
  if (!c) {
    return;
  }
  c.zoom = 1;
  c.x = (c.worldW - c.fitW) / 2;
  c.y = (c.worldH - c.fitH) / 2;
  c.interacted = true;
  topoCameraApply(svg);
}
function topoBindGestures(svg) {
  const points = new Map();
  let moved = false,
    suppress = false,
    prev = null,
    tapPick = null;
  const point = (e) => ({ x: e.clientX, y: e.clientY }),
    normal = (p) => {
      const r = svg.getBoundingClientRect();
      return {
        x: (p.x - r.left) / Math.max(1, r.width),
        y: (p.y - r.top) / Math.max(1, r.height),
      };
    };
  const sample = () => {
    const p = [...points.values()];
    return p.length >= 2
      ? {
          mid: { x: (p[0].x + p[1].x) / 2, y: (p[0].y + p[1].y) / 2 },
          span: Math.max(1, Math.hypot(p[0].x - p[1].x, p[0].y - p[1].y)),
          n: 2,
        }
      : p.length
        ? { mid: p[0], span: 1, n: 1 }
        : null;
  };
  const capture = () => {
    for (const id of points.keys()) {
      try {
        svg.setPointerCapture(id);
      } catch (e) {}
    }
  };
  svg.addEventListener("pointerdown", (e) => {
    if (e.pointerType === "mouse" && e.button !== 0) {
      return;
    }
    if (!points.size) {
      moved = false;
      suppress = false;
      tapPick =
        e.pointerType === "touch" || e.pointerType === "pen"
          ? e.target?.closest?.("[data-topo-pick]")?.onclick
          : null;
    }
    points.set(e.pointerId, point(e));
    prev = sample();
    if (points.size >= 2) {
      moved = true;
      suppress = true;
      tapPick = null;
      capture();
      svg.setAttribute("data-panning", "true");
    }
  });
  svg.addEventListener("pointermove", (e) => {
    if (!points.has(e.pointerId)) {
      return;
    }
    points.set(e.pointerId, point(e));
    const next = sample();
    if (!prev || prev.n !== next.n) {
      prev = next;
      return;
    }
    if (!moved && Math.hypot(next.mid.x - prev.mid.x, next.mid.y - prev.mid.y) < 6) {
      return;
    }
    if (!moved) {
      moved = true;
      suppress = true;
      tapPick = null;
      capture();
      svg.setAttribute("data-panning", "true");
    }
    topoCameraMove(svg, normal(prev.mid), normal(next.mid), next.span / prev.span);
    prev = next;
    e.preventDefault();
  });
  const end = (e) => {
    if (!points.has(e.pointerId)) {
      return;
    }
    points.delete(e.pointerId);
    prev = sample();
    if (!points.size) {
      svg.setAttribute("data-panning", "false");
      moved = false;
      tapPick = null;
    }
  };
  svg.addEventListener("pointerup", (e) => {
    const pick = points.has(e.pointerId) && points.size === 1 && !moved ? tapPick : null;
    end(e);
    if (pick) {
      suppress = true;
      e.preventDefault();
      pick();
    }
  });
  svg.addEventListener("pointercancel", end);
  svg.addEventListener("lostpointercapture", (e) => {
    if (e.target === svg) {
      end(e);
    }
  });
  svg.addEventListener("pointerleave", (e) => {
    if (!moved) {
      end(e);
    }
  });
  svg.addEventListener(
    "click",
    (e) => {
      if (suppress && (e.detail !== 0 || e.pointerType === "touch" || e.pointerType === "pen")) {
        e.preventDefault();
        e.stopImmediatePropagation();
        suppress = false;
      }
    },
    true
  );
  svg.addEventListener(
    "wheel",
    (e) => {
      if (!svg.topoCamera) {
        return;
      }
      e.preventDefault();
      const p = normal(point(e));
      topoCameraMove(svg, p, p, Math.exp(-Math.max(-160, Math.min(160, e.deltaY)) * 0.004));
    },
    { passive: false }
  );
}
function topoEdgeShape(a, b) {
  if (a === b) {
    const start = { x: a.x - 27, y: a.y - 24 },
      end = { x: a.x + 27, y: a.y - 26 },
      c1 = { x: a.x - 82, y: a.y - 92 },
      c2 = { x: a.x + 82, y: a.y - 92 };
    return {
      d: `M${start.x} ${start.y} C${c1.x} ${c1.y} ${c2.x} ${c2.y} ${end.x} ${end.y}`,
      end,
      point: (t) => {
        const u = 1 - t;
        return {
          x: u * u * u * start.x + 3 * u * u * t * c1.x + 3 * u * t * t * c2.x + t * t * t * end.x,
          y: u * u * u * start.y + 3 * u * u * t * c1.y + 3 * u * t * t * c2.y + t * t * t * end.y,
        };
      },
    };
  }
  const dx = b.x - a.x,
    dy = b.y - a.y,
    len = Math.max(1, Math.hypot(dx, dy)),
    ux = dx / len,
    uy = dy / len,
    pad = Math.min(57 / Math.max(Math.abs(ux), 1e-6), 22 / Math.max(Math.abs(uy), 1e-6), len * 0.4),
    start = { x: a.x + ux * (pad + 1), y: a.y + uy * (pad + 1) },
    end = { x: b.x - ux * (pad + 4), y: b.y - uy * (pad + 4) },
    curve = Math.min(24, Math.max(14, len * 0.09)),
    c = { x: (a.x + b.x) / 2 - uy * curve, y: (a.y + b.y) / 2 + ux * curve };
  return {
    d: `M${start.x} ${start.y} Q${c.x} ${c.y} ${end.x} ${end.y}`,
    end,
    point: (t) => {
      const u = 1 - t;
      return {
        x: u * u * start.x + 2 * u * t * c.x + t * t * end.x,
        y: u * u * start.y + 2 * u * t * c.y + t * t * end.y,
      };
    },
  };
}
function topoLabelPosition(shape, text, positions, labels, w, h) {
  const hw = Math.max(9, text.length * 3.9 + 3),
    hh = 8,
    overlap = (a, b) =>
      Math.max(0, Math.min(a.x + a.hw, b.x + b.hw) - Math.max(a.x - a.hw, b.x - b.hw)) *
      Math.max(0, Math.min(a.y + a.hh, b.y + b.hh) - Math.max(a.y - a.hh, b.y - b.hh));
  let best = null;
  for (const t of [0.84, 0.73, 0.92, 0.62]) {
    const p = shape.point(t),
      q = shape.point(Math.min(1, t + 0.02)),
      dx = q.x - p.x,
      dy = q.y - p.y,
      len = Math.max(1, Math.hypot(dx, dy));
    for (const offset of [11, 18, -11, -18, 0]) {
      const x = Math.max(hw + 2, Math.min(w - hw - 2, p.x - (dy / len) * offset)),
        y = Math.max(hh + 2, Math.min(h - hh - 2, p.y + (dx / len) * offset)),
        candidate = { x, y, hw, hh };
      let cost = (1 - t) * 25 + Math.abs(offset - 11) * 0.03;
      for (const n of positions.values()) {
        cost += overlap(candidate, { ...n, hw: 60, hh: 25 }) * 8;
      }
      for (const l of labels) {
        cost += overlap(candidate, l) * 3;
      }
      if (!best || cost < best.cost) {
        best = { ...candidate, cost };
      }
    }
  }
  return best;
}
function topoDraw() {
  const svg = $("topoSvg");
  svg.replaceChildren();
  if (!topoModel) {
    return;
  }
  const data = topoRecords(),
    matching = data.nodes.filter(topoMatches),
    edgeMatches = data.edges.filter(topoMatches),
    isSearch = $("topoSearch").value.trim(),
    keys = new Set(matching.map((r) => r.raw.key));
  if (isSearch) {
    for (const e of edgeMatches) {
      keys.add(e.raw.a);
      keys.add(e.raw.b);
    }
  }
  const max = Number($("topoLimit").value);
  let rows = data.nodes
    .filter((r) => keys.has(r.raw.key))
    .sort((a, b) => b.bytes - a.bytes || a.address.localeCompare(b.address));
  const chosen = topoSelection?.raw,
    pinned = chosen ? (topoSelection.type === "node" ? [chosen.key] : [chosen.a, chosen.b]) : [];
  const order = rows;
  rows = order.slice(0, max);
  for (const k of pinned) {
    if (rows.some((r) => r.raw.key === k)) {
      continue;
    }
    const r = order.find((r) => r.raw.key === k),
      i = rows.map((r) => !pinned.includes(r.raw.key)).lastIndexOf(true);
    if (r && i >= 0) {
      rows[i] = r;
    }
  }
  rows.sort((a, b) => order.indexOf(a) - order.indexOf(b));
  const mobile = typeof peMobileActive === "function" && peMobileActive();
  if (svg.clientWidth > 0 && svg.clientHeight > 0) {
    svg.topoLastSize = { w: svg.clientWidth, h: svg.clientHeight };
  }
  const size = svg.topoLastSize || { w: 920, h: 530 },
    base = topoViewport(size.w, size.h, mobile);
  const degree = new Map();
  for (const e of data.edges) {
    if (e.raw.a === e.raw.b) {
      continue;
    }
    for (const k of [e.raw.a, e.raw.b]) {
      degree.set(k, (degree.get(k) || 0) + 1);
    }
  }
  const hub =
      rows.length >= 4
        ? [...rows].sort((a, b) => (degree.get(b.raw.key) || 0) - (degree.get(a.raw.key) || 0))[0]
        : null,
    center = hub && (degree.get(hub.raw.key) || 0) >= 3 ? hub : null;
  const world = topoLayout(rows, center, base, mobile),
    { w, h, cx, cy, positions } = world;
  topoCameraConfigure(svg, base, world, mobile);
  svg.append(topoSvg("rect", { width: w, height: h, fill: "#fff" }));
  const defs = topoSvg("defs");
  for (const [id, color] of [
    ["topoArrow", "#7296b7"],
    ["topoArrowSelected", "#d97706"],
  ]) {
    const m = topoSvg("marker", {
      id,
      markerWidth: 9,
      markerHeight: 9,
      refX: 8,
      refY: 4,
      orient: "auto",
      markerUnits: "userSpaceOnUse",
    });
    m.append(topoSvg("path", { d: "M0 0 L8 4 L0 8 Z", fill: color }));
    defs.append(m);
  }
  svg.append(defs);
  const allEdges = data.edges
      .filter((r) => positions.has(r.raw.a) && positions.has(r.raw.b))
      .sort((a, b) => b.bytes - a.bytes),
    edges = allEdges.slice(0, 120),
    peak = Math.max(1, ...edges.map((r) => r.bytes)),
    labels = [],
    labelLayer = topoSvg("g", { "aria-hidden": "true" });
  for (const r of edges) {
    const a = positions.get(r.raw.a),
      b = positions.get(r.raw.b),
      sel = topoSelection?.type === "edge" && chosen?.key === r.raw.key,
      shape = topoEdgeShape(a, b),
      d = shape.d,
      count = fmt(r.packets),
      g = topoSvg("g", {
        tabindex: 0,
        role: "button",
        "aria-label": r.source + " to " + r.destination + " · " + count + " packets",
        "data-edge-key": r.raw.key,
        "data-topo-pick": "edge",
        style: "cursor:pointer",
      });
    g.append(
      topoSvg("title", {}, r.source + " → " + r.destination + " · " + count + " packets"),
      topoSvg("path", {
        d,
        fill: "none",
        stroke: sel ? "#d97706" : "#7296b7",
        "stroke-width": sel ? 4 : 1 + 4 * Math.sqrt(r.bytes / peak),
        "stroke-opacity": sel ? 1 : 0.65,
        "marker-end": `url(#${sel ? "topoArrowSelected" : "topoArrow"})`,
      }),
      topoSvg("path", {
        d,
        fill: "none",
        stroke: "transparent",
        "stroke-width": 16,
      })
    );
    g.onclick = () => topoSelect(r);
    g.onkeydown = (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        topoSelect(r);
      }
    };
    svg.append(g);
    const pos = topoLabelPosition(shape, count, positions, labels, w, h);
    labels.push(pos);
    const label = topoSvg(
      "text",
      {
        x: pos.x,
        y: pos.y,
        "text-anchor": "middle",
        "dominant-baseline": "central",
        "font-size": mobile ? 14 : 12,
        "font-weight": 700,
        fill: sel ? "#a6530b" : "#315d7a",
        stroke: "#fff",
        "stroke-width": 3.5,
        "paint-order": "stroke",
        "stroke-linejoin": "round",
        "data-edge-count": r.packets,
        "data-edge-key": r.raw.key,
        "pointer-events": "all",
        style: "cursor:pointer",
      },
      count
    );
    const target = topoSvg("g", {
        "data-topo-pick": "label",
        "data-edge-key": r.raw.key,
        style: "cursor:pointer",
      }),
      hit = topoSvg("rect", {
        x: pos.x - pos.hw - 3,
        y: pos.y - 11,
        width: 2 * pos.hw + 6,
        height: 22,
        fill: "#fff",
        "fill-opacity": 0,
        "pointer-events": "all",
        "data-edge-hit": r.raw.key,
      });
    target.append(hit, label);
    target.onclick = () => topoSelect(r);
    labelLayer.append(target);
  }
  svg.append(labelLayer);
  for (const { x, y, r } of positions.values()) {
    const selected = topoSelection?.type === "node" && chosen?.key === r.raw.key,
      group = r.category !== "Unicast",
      g = topoSvg("g", {
        transform: `translate(${x} ${y})`,
        tabindex: 0,
        role: "button",
        "aria-label": r.name,
        "data-topo-pick": "node",
        style: "cursor:pointer",
      });
    g.append(
      topoSvg("title", {}, r.name + " · " + r.address + " · " + r.category),
      topoSvg("rect", {
        x: -57,
        y: -22,
        width: 114,
        height: 44,
        rx: 6,
        fill: selected ? "#ffedd5" : group ? "#eef2ff" : "#e6f0fa",
        stroke: selected ? "#d97706" : group ? "#7663b0" : "#719ac1",
        "stroke-width": selected ? 2.5 : 1,
      }),
      topoSvg(
        "text",
        {
          x: 0,
          y: -4,
          "text-anchor": "middle",
          "font-size": mobile ? 12 : 11,
          "font-weight": 600,
          fill: "#24364a",
        },
        r.name.length > 18 ? r.name.slice(0, 16) + "…" : r.name
      ),
      topoSvg(
        "text",
        {
          x: 0,
          y: 12,
          "text-anchor": "middle",
          "font-size": 10,
          fill: "#52677b",
        },
        r.name !== r.address
          ? r.address.length > 20
            ? r.address.slice(0, 18) + "…"
            : r.address
          : r.category
      )
    );
    g.onclick = () => topoSelect(r);
    g.onkeydown = (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        topoSelect(r);
      }
    };
    svg.append(g);
  }
  if (!rows.length) {
    svg.append(
      topoSvg(
        "text",
        { x: cx, y: cy, "text-anchor": "middle", fill: "#60748a" },
        "No matching endpoints"
      )
    );
  }
  $("topoGraphNote").textContent = mobile
    ? `${rows.length}/${topoModel.nodes.size} endpoints · ${edges.length}/${topoModel.edges.size} links · pinch / drag · packets/direction`
    : `Showing ${rows.length} / ${topoModel.nodes.size} endpoints and ${edges.length} / ${topoModel.edges.size} directed links. Arrow labels show packet counts. Graph is limited to the highest-volume endpoints and 120 links; tables retain all entries.`;
}
function topoSetDetail(open) {
  $("topoMain").dataset.details = open ? "open" : "closed";
  $("topoDetail").hidden = !open;
  const b = $("topoDetailToggle"),
    label = open ? "Hide details" : "Show details";
  b.setAttribute("aria-expanded", String(open));
  b.setAttribute("aria-label", label);
  b.title = label;
  requestAnimationFrame(() => {
    if ($("topoDialog").open) {
      topoGrid?.resize?.();
      topoDraw();
    }
  });
}
function topoRender() {
  if (!topoModel) {
    return;
  }
  const mode = $("topoMode").value,
    isGraph = mode === "graph";
  $("topoGraph").hidden = !isGraph;
  $("topoGrid").hidden = isGraph;
  topoGrid?.destroy();
  topoGrid = null;
  const data = topoRecords();
  topoRows = (mode === "links" ? data.edges : data.nodes).filter(topoMatches);
  if (!isGraph) {
    const cols =
      mode === "links"
        ? [
            ["source", "Source", 145],
            ["destination", "Destination", 145],
            ["packets", "Packets", 85],
            ["bytes", "Frame bytes", 105],
            ["bandwidth", "Avg bit/s", 100],
            ["protocols", "Protocols", 120],
            ["comids", "ComIDs", 120],
            ["vlans", "VLANs", 0],
          ]
        : [
            ["name", "Name", 130],
            ["address", "Address", 155],
            ["category", "Class", 90],
            ["packets", "Packets", 80],
            ["tx", "TX", 65],
            ["rx", "RX", 65],
            ["bytes", "Frame bytes", 105],
            ["macs", "Observed MACs", 150],
            ["protocols", "Protocols", 110],
            ["comids", "ComIDs", 95],
            ["vlans", "VLANs", 0],
          ];
    const pick = (e) => topoSelect(topoRows.find((r) => r.recid === eventId(e)));
    topoGrid = makeTable("ps_topology", "topoGrid", cols, pick, (e) => {
      pick(e);
      topoApply();
    });
    tableRows(
      topoGrid,
      topoRows.map(({ raw, search, type, ...r }) =>
        Object.fromEntries(
          Object.entries(r).map(([k, v]) => [k, typeof v === "string" ? escapeHtml(v) : v])
        )
      )
    );
  }
  topoDraw();
  $("topoCount").textContent =
    fmt(topoModel.nodes.size) +
    " endpoints · " +
    fmt(topoModel.edges.size) +
    " directed links · " +
    fmt(topoModel.total) +
    " mapped packets · " +
    fmt(topoModel.unmapped) +
    " unmapped";
}
async function topoBuild() {
  const token = ++topoRun;
  $("topoCount").textContent = "Building inventory …";
  $("topoFilter").disabled = true;
  await tick();
  if (token !== topoRun || !$("topoDialog").open) {
    return;
  }
  const scope = $("topoScope").value;
  topoBase = scope === "view" ? $("filter").value.trim() : "";
  const source =
    scope === "view"
      ? view
      : scope === "all"
        ? packets
        : packets.filter((p) => p.file === Number(scope));
  topoModel = topologyModel(source);
  $("topoSvg").topoCamera = null;
  topoSelection = null;
  topoSelect(null);
  topoRender();
}
async function topoApply() {
  const r = topoSelection;
  if (!r) {
    return;
  }
  let expr =
    r.type === "node"
      ? topologyEndpointExpr(r.raw)
      : topologyEndpointExpr(topoModel.nodes.get(r.raw.a), "src") +
        " && " +
        topologyEndpointExpr(topoModel.nodes.get(r.raw.b), "dst");
  const scope = $("topoScope").value;
  if (scope !== "all" && scope !== "view") {
    expr = "frame.capture_id == " + Number(scope) + " && (" + expr + ")";
  }
  if (topoBase) {
    expr = "(" + topoBase + ") && (" + expr + ")";
  }
  $("topoDialog").close();
  await analysisFilter(expr);
}
$("topoOpen").onclick = () => {
  if (busy) {
    return;
  }
  $("topoScope").replaceChildren(
    new Option("Displayed packets", "view"),
    new Option("All loaded packets", "all"),
    ...captures.map((c) => new Option(c.name, String(c.id)))
  );
  $("topoSearch").value = "";
  topoSetDetail(!peMobileActive());
  $("topoDialog").showModal();
  topoBuild();
};
$("topoDetailToggle").onclick = () => topoSetDetail($("topoDetail").hidden);
$("topoClose").onclick = () => $("topoDialog").close();
$("topoDialog").onclose = () => {
  topoRun++;
  topoGrid?.destroy();
  topoGrid = null;
  topoModel = null;
  topoRows = [];
  topoSelection = null;
  $("topoSvg").topoCamera = null;
};
$("topoScope").onchange = topoBuild;
$("topoMode").onchange = topoRender;
$("topoSearch").oninput = () => {
  $("topoSvg").topoCamera = null;
  topoSelect(null);
  topoRender();
};
$("topoLimit").onchange = () => {
  $("topoSvg").topoCamera = null;
  topoDraw();
};
$("topoFilter").onclick = topoApply;
$("topoAlias").onclick = () => {
  const r = topoSelection;
  if (r?.type !== "node") {
    return;
  }
  const value = prompt("Endpoint alias (empty removes alias)", topoAlias[r.raw.key] || "");
  if (value === null) {
    return;
  }
  if (value.trim()) {
    topoAlias[r.raw.key] = value.trim().slice(0, 120);
  } else {
    delete topoAlias[r.raw.key];
  }
  try {
    localStorage.setItem("packetscope.topology.aliases.v1", JSON.stringify(topoAlias));
  } catch (e) {
    status("Alias could not be persisted: " + e.message);
  }
  topoSelect(r);
  topoRender();
};
$("topoCsv").onclick = () => {
  if (!topoModel) {
    return;
  }
  const data = topoRecords(),
    mode = $("topoMode").value,
    rows = (mode === "links" ? data.edges : data.nodes).filter(topoMatches),
    keys =
      mode === "links"
        ? [
            "source",
            "sourceAddress",
            "destination",
            "destinationAddress",
            "packets",
            "bytes",
            "bandwidth",
            "protocols",
            "vlans",
            "comids",
          ]
        : [
            "name",
            "address",
            "category",
            "packets",
            "tx",
            "rx",
            "bytes",
            "macs",
            "protocols",
            "vlans",
            "comids",
          ];
  const csv = (v) => {
    let text = String(v ?? "");
    if (typeof v === "string" && /^[=+@\-\t\r]/.test(text)) {
      text = "'" + text;
    }
    return '"' + text.replace(/"/g, '""') + '"';
  };
  download(
    mode === "links" ? "communication-links.csv" : "device-inventory.csv",
    "\ufeff" +
      [keys.join(","), ...rows.map((r) => keys.map((k) => csv(r[k])).join(","))].join("\r\n"),
    "text/csv;charset=utf-8"
  );
};
$("topoExportSvg").onclick = () => {
  if (!topoModel) {
    return;
  }
  const source = $("topoSvg"),
    svg = source.cloneNode(true),
    c = source.topoCamera;
  if (c) {
    svg.setAttribute("viewBox", `0 0 ${c.worldW} ${c.worldH}`);
  }
  svg.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  const dim = svg.getAttribute("viewBox").split(/\s+/).map(Number);
  svg.setAttribute("width", String(dim[2] || 920));
  svg.setAttribute("height", String(dim[3] || 530));
  svg.setAttribute("font-family", "system-ui,sans-serif");
  download("network-topology.svg", new XMLSerializer().serializeToString(svg), "image/svg+xml");
};

topoBindGestures($("topoSvg"));
$("topoZoomFit").onclick = () => topoCameraFit($("topoSvg"));
for (const [id, factor] of [
  ["topoZoomIn", 1.4],
  ["topoZoomOut", 1 / 1.4],
]) {
  $(id).onclick = () =>
    topoCameraMove($("topoSvg"), { x: 0.5, y: 0.5 }, { x: 0.5, y: 0.5 }, factor);
}
let topoResizeQueued = false;
if (typeof ResizeObserver === "function") {
  const observer = new ResizeObserver(() => {
    if (topoResizeQueued || !$("topoDialog").open || $("topoGraph").hidden) {
      return;
    }
    topoResizeQueued = true;
    requestAnimationFrame(() => {
      topoResizeQueued = false;
      if ($("topoDialog").open && !$("topoGraph").hidden) {
        topoDraw();
      }
    });
  });
  observer.observe($("topoSvg"));
}
