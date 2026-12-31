// RC69 on-demand industrial timing. No work on the packet import hot path.
const INDUSTRIAL_TIMING_LIMITS = {
  observations: 500000,
  streams: 4096,
  gapRanges: 10000,
};
const IT = "timing.";
Object.assign(
  BASE_FIELDS,
  Object.fromEntries(
    Object.entries({
      stream: "Industrial timing stream ID (on-demand snapshot)",
      interval_ms: "Capture-order interval between observations (ms)",
      nominal_ms: "Configured nominal cycle (ms)",
      jitter_ms: "Signed arrival interval minus nominal (ms)",
      counter_step: "Forward protocol counter difference",
      counter_ms: "PROFINET counter difference × 31.25 µs (not arrival interval)",
      cycle_ms: "Capture interval between consecutive forward protocol counter slots",
      cycle_jitter_ms: "Consecutive forward cycle minus nominal (ms)",
      late: "Arrival interval above nominal tolerance",
      early: "Arrival interval below nominal tolerance",
      gap_candidates: "Unobserved protocol counter slots at forward jump (candidate)",
      gap_unobserved: "Counter slots still unobserved in analyzed epoch (candidate)",
      gap_recovered: "Previously unobserved counter slot subsequently seen",
      duplicate: "Repeated latest protocol counter",
      backward: "Backward counter / possible reorder or restart",
      counter_discontinuity: "Counter epoch changed or unresolvable jump",
      timestamp_regression: "Capture timestamp regressed",
      timestamp_missing: "Capture timestamp missing",
      slot_estimate: "Arrival-based potential empty slots, not sequence loss",
      issues: "Any timing or counter hint",
    }).map(([k, v]) => [IT + k, v])
  )
);
function industrialTimingEvent(p, reconstructed = null) {
  const f = reconstructed?.fields ?? p.f,
    q = reconstructed?.transport ?? p,
    scope = [p.file ?? 0, p.interfaceKey ?? p.link ?? null, p.f["vlan.id"] ?? f["vlan.id"] ?? null];
  let protocol,
    src,
    dst,
    selector,
    counter = null,
    signature = null,
    wkc = null,
    extra = "";
  if (
    f.trdp &&
    f.udp &&
    !f["trdp.md"] &&
    f["trdp.msgtype"] === 0x5064 &&
    Number.isInteger(f["trdp.comid"]) &&
    Number.isInteger(f["trdp.sequence"])
  ) {
    protocol = "TRDP";
    src = q.src;
    dst = q.dst;
    selector = f["trdp.comid"];
    counter = f["trdp.sequence"];
    signature = [q.sp, q.dp, selector];
    extra = "ComID " + selector + " · " + q.sp + " → " + q.dp;
  } else if (
    f.pn_rt &&
    f["pn_rt.cyclic"] &&
    !f["pn_rt.truncated"] &&
    Number.isInteger(f["pn_rt.cycle_counter"])
  ) {
    protocol = "PROFINET";
    src = f["eth.src"] ?? q.src;
    dst = f["eth.dst"] ?? q.dst;
    selector = f["pn_rt.frame_id"];
    counter = f["pn_rt.cycle_counter"];
    signature = [selector];
    extra = "FrameID 0x" + selector.toString(16);
  } else if (
    f.ecat &&
    f["ecat.type"] === 1 &&
    !f["ecat.malformed"] &&
    !f["ecat.truncated"] &&
    !f["ecat.decode_limited"] &&
    Number.isInteger(f["ecat.datagram_count"]) &&
    f["ecat.datagram_count"] > 0
  ) {
    protocol = "EtherCAT";
    src = f["eth.src"] ?? q.src;
    dst = f["eth.dst"] ?? q.dst;
    signature = [];
    const commands = [],
      wk = [];
    for (let i = 0; i < f["ecat.datagram_count"]; i++) {
      const k = "ecat.datagrams[" + i + "].",
        cmd = f[k + "command"],
        addr = f[k + "address"],
        len = f[k + "data_length"];
      if (![cmd, addr, len].every(Number.isInteger)) {
        return null;
      }
      signature.push([cmd, addr, len]);
      commands.push((ECAT_COMMANDS[cmd] || String(cmd)) + "@0x" + addr.toString(16) + "/" + len);
      wk.push(f[k + "wkc"]);
    }
    wkc = wk.join(", ");
    extra = commands.join(" / ");
    selector = extra;
  } else {
    return null;
  }
  const key = JSON.stringify([...scope, protocol, src, dst, signature]);
  return {
    key,
    protocol,
    file: scope[0],
    iface: scope[1],
    vlan: scope[2],
    src,
    dst,
    selector,
    extra,
    counter,
    wkc,
    packet: p,
    frame: p.id,
    reconstructedFrames: reconstructed?.frames ?? null,
  };
}
function timingDeltaMs(p, q) {
  if (!p || !q) {
    return null;
  }
  const t = referenceSeconds(p, q);
  return Number.isFinite(t) ? t * 1000 : null;
}
function timingStats(values) {
  const a = values.filter(Number.isFinite);
  if (!a.length) {
    return {
      n: 0,
      min: null,
      max: null,
      mean: null,
      sd: null,
      p50: null,
      p95: null,
      p99: null,
    };
  }
  let mean = 0,
    m2 = 0,
    n = 0;
  for (const x of a) {
    n++;
    const d = x - mean;
    mean += d / n;
    m2 += d * (x - mean);
  }
  a.sort((x, y) => x - y);
  const q = (p) => a[Math.ceil(p * n) - 1];
  return {
    n,
    min: a[0],
    max: a[n - 1],
    mean,
    sd: Math.sqrt(Math.max(0, m2 / n)),
    p50: q(0.5),
    p95: q(0.95),
    p99: q(0.99),
  };
}
function timingHistogram(samples, key, bins = 32) {
  const good = samples.filter((s) => Number.isFinite(s[key]));
  if (!good.length) {
    return { bins: [], min: null, max: null, n: 0 };
  }
  bins = Math.min(100, Math.max(1, Math.floor(bins) || 32));
  let min = Infinity,
    max = -Infinity;
  for (const s of good) {
    min = Math.min(min, s[key]);
    max = Math.max(max, s[key]);
  }
  if (min === max) {
    const d = Math.max(0.000001, Math.abs(min) * 0.01);
    min -= d;
    max += d;
  }
  const span = (max - min) / bins,
    rows = Array.from({ length: bins }, (_, i) => ({
      lo: min + i * span,
      hi: i === bins - 1 ? max : min + (i + 1) * span,
      count: 0,
      first: null,
      last: i === bins - 1,
    }));
  for (const s of good) {
    const i = Math.min(bins - 1, Math.max(0, Math.floor((s[key] - min) / span)));
    rows[i].count++;
    rows[i].first ??= s.frame;
  }
  return { bins: rows, min, max, n: good.length };
}
function timingNominal(r, project, options) {
  const override = options.overrides?.get(r.key),
    manual = Number(override?.nominal ?? options.nominal ?? 0),
    tol = Number(override?.tolerance ?? options.tolerance ?? 10),
    xml = r.protocol === "TRDP" ? project.get(r.selector) : null;
  if (
    !Number.isFinite(manual) ||
    manual < 0 ||
    manual > 86400000 ||
    !Number.isFinite(tol) ||
    tol < 0 ||
    tol > 1000
  ) {
    throw Error("Invalid timing configuration");
  }
  return {
    nominal:
      manual > 0 ? manual : xml && !xml.timingAmbiguous && xml.cycle > 0 ? xml.cycle / 1000 : null,
    source:
      manual > 0
        ? override
          ? "Stream override"
          : "Manual default"
        : xml && !xml.timingAmbiguous && xml.cycle > 0
          ? "TRDP XML"
          : "Not configured",
    tolerance: tol,
  };
}
function timingFinish(r, project, options) {
  const { nominal, source, tolerance } = timingNominal(r, project, options);
  Object.assign(r, { nominal, nominalSource: source, tolerance });
  const slack = nominal === null ? null : (nominal * tolerance) / 100,
    pn = r.protocol === "PROFINET",
    trdp = r.protocol === "TRDP",
    mod = pn ? 65536 : 4294967296;
  const ticks = pn && nominal !== null ? nominal / 0.03125 : null,
    unit = trdp
      ? 1
      : pn && ticks >= 1 && ticks < 32768 && Math.abs(ticks - Math.round(ticks)) < 1e-8
        ? Math.round(ticks)
        : null;
  r.counterUnit = unit;
  r.gaps = 0;
  r.unobserved = 0;
  r.recovered = 0;
  r.duplicates = 0;
  r.backward = 0;
  r.discontinuities = 0;
  r.regressions = 0;
  r.untimed = 0;
  r.late = 0;
  r.early = 0;
  r.slots = 0;
  r.trackingLimited = false;
  let first = null,
    prev = null,
    high = null,
    highAbs = null,
    highPacket = null,
    back = null,
    backRun = 0,
    ranges = [],
    timeValues = [],
    jitters = [],
    counterValues = [],
    cycles = [],
    cycleJitters = [];
  for (const s of r.samples) {
    const p = s.packet;
    s.packet = null;
    let dt = null;
    if (Number.isFinite(p.ts)) {
      if (!first) {
        first = p;
      }
      s.x = timingDeltaMs(p, first) / 1000;
      if (prev) {
        dt = timingDeltaMs(p, prev);
        s.interval = dt;
        if (dt < 0) {
          s.regression = true;
          r.regressions++;
          dt = null;
          s.interval = null;
        } else if (dt !== null) {
          timeValues.push(dt);
          if (nominal !== null) {
            s.jitter = dt - nominal;
            jitters.push(s.jitter);
            const eps = Math.max(1e-9, nominal * 1e-9);
            if (s.jitter > slack + eps) {
              s.late = true;
              r.late++;
              const n = Math.round(dt / nominal);
              if (n >= 2 && n <= 1000000 && Math.abs(dt - n * nominal) <= slack + eps) {
                s.slots = n - 1;
                r.slots += s.slots;
              }
            } else if (s.jitter < -slack - eps) {
              s.early = true;
              r.early++;
            }
          }
        }
      }
      prev = p;
    } else {
      s.untimed = true;
      r.untimed++;
      prev = null;
    }
    if ((pn || trdp) && Number.isInteger(s.counter)) {
      const current = s.counter,
        fromHigh = timingDeltaMs(p, highPacket);
      const rebase = () => {
        high = current;
        highAbs = current;
        highPacket = p;
        ranges = [];
        back = null;
        backRun = 0;
      };
      const discontinuity = () => {
        s.discontinuity = true;
        r.discontinuities++;
        rebase();
      };
      if (high === null) {
        rebase();
      } else if (pn && (fromHigh === null || fromHigh < 0 || fromHigh >= 1024)) {
        discontinuity();
      } else {
        const step = (current - high + mod) % mod;
        if (step === 0) {
          s.duplicate = true;
          r.duplicates++;
          backRun = 0;
        } else if (step < mod / 2) {
          if (trdp && step > 1000000) {
            discontinuity();
          } else {
            s.step = step;
            if (pn) {
              s.counterMs = step * 0.03125;
              counterValues.push(s.counterMs);
            }
            if (
              unit !== null &&
              step === unit &&
              fromHigh !== null &&
              fromHigh >= 0 &&
              !s.regression &&
              !s.untimed
            ) {
              s.cycle = fromHigh;
              cycles.push(s.cycle);
              if (nominal !== null) {
                s.cycleJitter = s.cycle - nominal;
                cycleJitters.push(s.cycleJitter);
              }
            }
            if (unit !== null && step > unit && step % unit === 0) {
              const count = step / unit - 1;
              s.gap = count;
              s.unobserved = count;
              r.gaps += count;
              r.unobserved += count;
              if (ranges.length >= INDUSTRIAL_TIMING_LIMITS.gapRanges) {
                r.trackingLimited = true;
              } else {
                ranges.push({
                  lo: highAbs + unit,
                  hi: highAbs + step - unit,
                  unit,
                  owner: s,
                });
              }
            }
            high = current;
            highAbs += step;
            highPacket = p;
            back = null;
            backRun = 0;
          }
        } else {
          s.backward = true;
          r.backward++;
          const abs = highAbs - ((high - current + mod) % mod);
          let l = 0,
            h = ranges.length;
          while (l < h) {
            const mid = (l + h) >>> 1;
            if (ranges[mid].hi < abs) {
              l = mid + 1;
            } else {
              h = mid;
            }
          }
          const range = ranges[l];
          if (range && abs >= range.lo && abs <= range.hi && (abs - range.lo) % range.unit === 0) {
            s.recovered = true;
            r.recovered++;
            r.unobserved--;
            range.owner.unobserved--;
            if (range.lo === range.hi) {
              ranges.splice(l, 1);
            } else if (abs === range.lo) {
              range.lo += range.unit;
            } else if (abs === range.hi) {
              range.hi -= range.unit;
            } else if (ranges.length < INDUSTRIAL_TIMING_LIMITS.gapRanges) {
              const right = { ...range, lo: abs + range.unit };
              range.hi = abs - range.unit;
              ranges.splice(l + 1, 0, right);
            } else {
              range.hi = abs - range.unit;
              r.trackingLimited = true;
            }
            back = null;
            backRun = 0;
          } else if (unit !== null) {
            backRun = back !== null && (current - back + mod) % mod === unit ? backRun + 1 : 1;
            back = current;
            if (backRun >= 3) {
              discontinuity();
            }
          }
        }
      }
    }
    s.issue = !!(
      s.regression ||
      s.untimed ||
      s.late ||
      s.early ||
      s.gap ||
      s.duplicate ||
      s.backward ||
      s.discontinuity
    );
  }
  r.stats = timingStats(timeValues);
  r.jitterStats = timingStats(jitters);
  r.counterStats = timingStats(counterValues);
  r.cycleStats = timingStats(cycles);
  r.cycleJitterStats = timingStats(cycleJitters);
  r.issues = r.samples.reduce((n, s) => n + Number(s.issue), 0);
  r.startFrame = r.samples[0]?.frame ?? null;
  return r;
}
async function industrialTimingAnalyze(
  ps,
  project = new Map(),
  options = {},
  yieldFn = async () => true,
  reconstructedRows = []
) {
  const groups = new Map(),
    rows = [],
    reconstructed = new Map(
      reconstructedRows
        .filter((r) => r.group && r.transport?.f.udp && r.fields.trdp && !r.fields["trdp.md"])
        .map((r) => [r.frame, r])
    );
  let observations = 0,
    omitted = 0,
    skippedStreams = 0,
    scanned = 0,
    limited = false;
  for (const p of ps) {
    if ((scanned++ & 8191) === 8191 && !(await yieldFn(scanned, ps.length))) {
      return null;
    }
    const e = industrialTimingEvent(p, reconstructed.get(p.id));
    if (!e) {
      continue;
    }
    if (options.protocol && options.protocol !== "all" && e.protocol !== options.protocol) {
      continue;
    }
    if (observations >= INDUSTRIAL_TIMING_LIMITS.observations) {
      omitted++;
      limited = true;
      continue;
    }
    let r = groups.get(e.key);
    if (!r) {
      if (rows.length >= INDUSTRIAL_TIMING_LIMITS.streams) {
        omitted++;
        skippedStreams++;
        limited = true;
        continue;
      }
      r = {
        id: rows.length + 1,
        key: e.key,
        protocol: e.protocol,
        file: e.file,
        iface: e.iface,
        vlan: e.vlan,
        src: e.src,
        dst: e.dst,
        selector: e.selector,
        extra: e.extra,
        samples: [],
      };
      groups.set(e.key, r);
      rows.push(r);
    }
    r.samples.push({
      frame: e.frame,
      packet: e.packet,
      counter: e.counter,
      wkc: e.wkc,
      frames: e.reconstructedFrames,
    });
    observations++;
  }
  for (let i = 0; i < rows.length; i++) {
    timingFinish(rows[i], project, options);
    if ((i & 31) === 31 && !(await yieldFn(scanned, ps.length))) {
      return null;
    }
  }
  return { rows, observations, omitted, skippedStreams, limited, scanned };
}
function timingSampleFields(r, s) {
  const f = { "timing.stream": r.id };
  if (r.nominal !== null) {
    f["timing.nominal_ms"] = r.nominal;
  }
  for (const [k, v] of [
    ["interval_ms", s.interval],
    ["jitter_ms", s.jitter],
    ["counter_step", s.step],
    ["counter_ms", s.counterMs],
    ["cycle_ms", s.cycle],
    ["cycle_jitter_ms", s.cycleJitter],
    ["gap_candidates", s.gap],
    ["gap_unobserved", s.unobserved],
    ["slot_estimate", s.slots],
  ]) {
    if (Number.isFinite(v)) {
      f[IT + k] = v;
    }
  }
  for (const [k, v] of [
    ["late", s.late],
    ["early", s.early],
    ["duplicate", s.duplicate],
    ["backward", s.backward],
    ["counter_discontinuity", s.discontinuity],
    ["timestamp_regression", s.regression],
    ["timestamp_missing", s.untimed],
    ["gap_recovered", s.recovered],
    ["issues", s.issue],
  ]) {
    if (v) {
      f[IT + k] = true;
    }
  }
  return f;
}
