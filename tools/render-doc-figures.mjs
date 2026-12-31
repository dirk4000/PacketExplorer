// Reproduce the actual PacketExplorer topology SVG from public synthetic demo traffic.
// A minimal DOM adapter serializes production topoDraw output; this is a graph export, not a browser screenshot.
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), ".."),
  html = fs.readFileSync(path.join(root, "index.html"), "utf8");
for (const id of ["core", "luaIR"])
  vm.runInThisContext(html.match(new RegExp('<script id="' + id + '">([\\s\\S]*?)</script>'))[1]);
const raw = fs.readFileSync(path.join(root, "examples/topology-demo.pcap")),
  buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength),
  packets = [];
for (const m of parseCapture(buf))
  packets.push({ ...m, ...decode(buf, m), id: packets.length + 1, file: 0 });
const aliases = {
  "ip|10.77.0.10": "PLC-A",
  "ip|10.77.0.11": "PLC-B",
  "ip|10.77.0.20": "Remote I/O",
  "ip|10.77.0.30": "HMI",
  "ip|10.77.0.40": "Historian",
  "ip|10.77.0.50": "Syslog",
  "ip|10.77.0.60": "Time server",
  "ip|10.77.0.70": "Engineering",
  "ip|239.77.0.1": "Process data",
};
const app = fs.readFileSync(path.join(root, "src/analysis/topology-ui.js"), "utf8");
const grab = (a, b) => {
  const start = app.indexOf(a),
    end = app.indexOf(b, start + 1);
  assert(start >= 0 && end > start, a);
  return app.slice(start, end);
};
const declarations = [
  grab("const topoName =", "const topoList ="),
  grab("const topoList =", "const topoTime ="),
  grab("const topoSvg =", "function topoSelect("),
];
const check = process.argv.includes("--check");
const args = process.argv.slice(2);
assert(
  args.every((x) => x === "--check"),
  "Usage: node tools/render-doc-figures.mjs [--check]"
);
const escape = (s) =>
  String(s).replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" })[c]
  );
class Element {
  constructor(tag) {
    this.tag = tag;
    this.attrs = {};
    this.children = [];
    this.textContent = "";
  }
  setAttribute(k, v) {
    this.attrs[k] = String(v);
  }
  append(...nodes) {
    this.children.push(...nodes);
  }
  replaceChildren() {
    this.children = [];
  }
  get xml() {
    return `<${this.tag}${Object.entries(this.attrs)
      .map(([k, v]) => ` ${k}="${escape(v)}"`)
      .join(
        ""
      )}>${escape(this.textContent)}${this.children.map((n) => n.xml).join("")}</${this.tag}>`;
  }
}
const render = new Function(
  "topoModel",
  "topoAlias",
  "document",
  "elements",
  "selectedKey",
  `const $=id=>elements[id],fmt=n=>new Intl.NumberFormat('en-US').format(n);let topoSelection=selectedKey?{type:'node',raw:topoModel.nodes.get(selectedKey)}:null;function topoSelect(){};${declarations.join("\n")}\n${grab("function topoMatches(", "function topoSetDetail(")}\ntopoDraw();return $('topoSvg');`
);
const out = path.join(root, "docs/images");
if (!check) fs.mkdirSync(out, { recursive: true });
function save(name, data) {
  const dest = path.join(out, name);
  if (check) assert.equal(fs.readFileSync(dest, "utf8"), data, "Stale generated figure: " + name);
  else fs.writeFileSync(dest, data);
}
function figure(name, rows, selected = null) {
  const model = topologyModel(rows),
    svg = new Element("svg");
  svg.clientWidth = 920;
  svg.clientHeight = 530;
  for (const [k, v] of Object.entries({
    xmlns: "http://www.w3.org/2000/svg",
    width: 920,
    height: 530,
    viewBox: "0 0 920 530",
    "font-family": "Arial, sans-serif",
    role: "img",
    "aria-label": "PacketExplorer topology graph from synthetic demo packets",
  }))
    svg.setAttribute(k, v);
  const els = {
    topoSvg: svg,
    topoLimit: { value: "12" },
    topoSearch: { value: "" },
    topoGraphNote: {},
  };
  render(model, aliases, { createElementNS: (_, tag) => new Element(tag) }, els, selected);
  const flat = (e) => [e, ...e.children.flatMap(flat)],
    all = flat(svg);
  assert.equal(all.filter((e) => e.attrs["data-topo-pick"] === "node").length, model.nodes.size);
  assert.equal(all.filter((e) => e.attrs["data-topo-pick"] === "edge").length, model.edges.size);
  const labels = all.filter((e) => e.attrs["data-edge-count"] !== undefined);
  assert.equal(labels.length, model.edges.size);
  assert.deepEqual(
    new Map(labels.map((e) => [e.attrs["data-edge-key"], Number(e.attrs["data-edge-count"])])),
    new Map([...model.edges].map(([key, e]) => [key, e.packets]))
  );
  assert.equal(svg.topoCamera.zoom, 1);
  const c = svg.topoCamera;
  assert(c.w + 1e-8 >= c.worldW && c.h + 1e-8 >= c.worldH);
  save(name + ".svg", svg.xml + "\n");
  return {
    figure: name,
    packets: model.total,
    nodes: model.nodes.size,
    directedLinks: model.edges.size,
    note: els.topoGraphNote.textContent,
  };
}
const a = figure("network-topology", packets, "ip|10.77.0.10");
const fn = compileRegistry(defaultConfig()).compileView("trdp");
const b = figure(
  "network-topology-trdp",
  packets.filter((p) => fn(p.f))
);
assert.deepEqual([a.packets, a.nodes, a.directedLinks], [440, 9, 11]);
assert(b.nodes < a.nodes && b.packets < a.packets);
save(
  "topology-data.json",
  JSON.stringify(
    {
      source: "examples/topology-demo.pcap",
      kind: "production SVG graph export, minimal DOM adapter; not a screenshot",
      aliases,
      figures: [a, b],
    },
    null,
    2
  ) + "\n"
);
console.log(a, b);
