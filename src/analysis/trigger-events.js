// Trigger rules are evaluated in timestamp order within each capture, never across captures.
const triggerModes = {
  rising: "Rising Edge",
  falling: "Falling Edge",
  change: "Value Change",
  above: "Threshold >",
  below: "Threshold <",
  condition: "Condition becomes true",
  match: "Every match",
  timeout: "Timeout",
};
const triggerDefault = () => ({
  name: "New trigger",
  enabled: true,
  mode: "above",
  field: "virtual.deltaDisplayedMs",
  expr: "",
  keys: "",
  threshold: 15,
  pre: 500,
  post: 500,
});
function validateTriggers(p, reg) {
  p.triggers ??= [];
  if (!Array.isArray(p.triggers) || p.triggers.length > 100) {
    throw Error("Invalid trigger list");
  }
  for (const r of p.triggers) {
    if (
      !r ||
      typeof r.name !== "string" ||
      !r.name.trim() ||
      r.name.length > 100 ||
      typeof r.enabled !== "boolean" ||
      !Object.hasOwn(triggerModes, r.mode) ||
      typeof r.expr !== "string" ||
      typeof r.keys !== "string" ||
      !Number.isFinite(r.threshold) ||
      !Number.isFinite(r.pre) ||
      !Number.isFinite(r.post) ||
      r.pre < 0 ||
      r.post < 0 ||
      r.pre + r.post <= 0
    ) {
      throw Error("Invalid trigger: " + (r?.name || ""));
    }
    if (["timeout", "condition", "match"].includes(r.mode) && !r.expr.trim()) {
      throw Error(r.name + ": Condition erforderlich");
    }
    if (r.mode === "timeout" && r.threshold <= 0) {
      throw Error(r.name + ": Timeout muss positiv sein");
    }
    if (!["timeout", "condition", "match"].includes(r.mode) && !reg.known.has(r.field)) {
      throw Error(r.name + ": unknown field " + r.field);
    }
    for (const k of triggerKeys(r)) {
      if (!reg.known.has(k)) {
        throw Error(r.name + ": unknown grouping key " + k);
      }
    }
    reg.compile(r.expr);
  }
}
const triggerKeys = (r) =>
  r.keys
    .split(",")
    .map((k) => k.trim())
    .filter(Boolean);
function triggerDemo(known) {
  const base = triggerDefault(),
    group = "ip.src, ip.dst, trdp.comid",
    match = "trdp.comid == 1001";
  return [
    {
      ...base,
      name: "Cycle > 15 ms",
      mode: "above",
      threshold: 15,
      keys: group,
      expr: match,
    },
    {
      ...base,
      name: "TRDP Timeout 15 ms",
      mode: "timeout",
      threshold: 15,
      expr: match,
      keys: group,
    },
    ...(known.has("trdp.data.c1001.errorActive")
      ? [
          {
            ...base,
            name: "Error active",
            mode: "rising",
            field: "trdp.data.c1001.errorActive",
            keys: group,
            expr: match,
          },
        ]
      : []),
    ...(known.has("trdp.data.c1001.doorOpen")
      ? [
          {
            ...base,
            name: "Door state changed",
            mode: "change",
            field: "trdp.data.c1001.doorOpen",
            keys: group,
            expr: match,
          },
        ]
      : []),
  ];
}
function triggerGapMs(p, old) {
  const scale = p.tsScale && p.tsScale === old.tsScale ? p.tsScale : 0,
    ticks = scale ? (p.tsSec - old.tsSec) * scale + p.tsFrac - old.tsFrac : 0;
  return scale && Number.isSafeInteger(ticks)
    ? ticks / (scale / 1000)
    : (p.f["frame.time_relative"] - old.f["frame.time_relative"]) * 1000;
}
function triggerScan(rows, rules, reg) {
  const events = [],
    ordered = rows
      .filter((p) => Number.isFinite(p.f["frame.time_relative"]))
      .slice()
      .sort(
        (a, b) =>
          a.file - b.file || a.f["frame.time_relative"] - b.f["frame.time_relative"] || a.id - b.id
      );
  for (const r of rules) {
    if (!r.enabled) {
      continue;
    }
    const fn = reg.compile(r.expr),
      keys = triggerKeys(r),
      state = new Map();
    for (const p of ordered) {
      const f = p.f,
        t = f["frame.time_relative"],
        keyvals = keys.map((k) => f[k]);
      if (keyvals.some((v) => v == null)) {
        continue;
      }
      const key = JSON.stringify([p.file, ...keyvals]),
        old = state.get(key);
      let v = f[r.field],
        match = fn(f),
        fire = false,
        at = t,
        description = "";
      if (r.mode === "condition" || r.mode === "match") {
        v = match;
        fire = match && (r.mode === "match" || !old?.v);
      } else {
        if (!match) {
          continue;
        }
        if (r.mode === "timeout") {
          if (old) {
            v = triggerGapMs(p, old.p);
            fire = v > r.threshold + 1e-6;
            at = old.t + r.threshold / 1000;
            description = "Interval " + Number(v.toFixed(6)) + " ms; next packet #" + p.id;
          } else {
            v = null;
          }
        } else {
          if (
            v == null ||
            typeof v === "object" ||
            (typeof v === "number" && !Number.isFinite(v))
          ) {
            continue;
          }
          if (r.mode === "change") {
            fire = !!old && old.v !== v;
          } else if (r.mode === "rising" || r.mode === "falling") {
            if (![0, 1, false, true].includes(v)) {
              continue;
            }
            fire = !!old && (r.mode === "rising" ? !old.v && !!v : !!old.v && !v);
          } else {
            if (typeof v !== "number") {
              continue;
            }
            const test = (x) => (r.mode === "above" ? x > r.threshold : x < r.threshold);
            fire = test(v) && (!old || !test(old.v));
          }
        }
      }
      state.set(key, { t, v, p });
      if (fire) {
        events.push({
          time: at,
          packetTime: t,
          id: p.id,
          file: p.file,
          name: r.name,
          mode: r.mode,
          field: r.field,
          value: v,
          previous: old?.v,
          group: keyvals.join(" / "),
          description,
          pre: r.pre,
          post: r.post,
        });
      }
    }
  }
  return events
    .sort((a, b) => a.time - b.time || a.file - b.file || a.id - b.id)
    .map((e, i) => ({ ...e, recid: i + 1 }));
}
