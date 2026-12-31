// TRDP PD analytics. Capture-order observations, not proof of on-wire loss.
const TRDP_A = "trdp.analysis.";
Object.assign(
  BASE_FIELDS,
  Object.fromEntries(
    Object.entries({
      stream: "PD stream identifier",
      delta_ms: "Arrival interval (ms)",
      cycle_ms: "Forward consecutive sequence interval (ms)",
      nominal_ms: "Configured cycle (ms)",
      jitter_ms: "Signed deviation from nominal cycle (ms)",
      cycle_violation: "Cycle tolerance exceeded",
      sequence_step: "Modulo 2^32 forward sequence step",
      gap: "Unobserved sequence numbers at forward jump (candidate)",
      gap_recovered: "Previously missing sequence later observed",
      gap_unresolved: "Sequence IDs still unobserved after analysis (candidate)",
      gap_tracking_limited: "Gap tracking capacity reached",
      duplicate: "Repeated latest sequence counter",
      backward: "Backward sequence / possible reordering",
      reset_candidate: "Three sequential backward counters / possible restart",
      large_jump: "Large forward jump, not counted as loss",
      wrap: "32-bit sequence wrap",
      burst: "Short interval following a long interval (candidate)",
      timeout_gap: "Observed silence exceeds configured timeout",
      timeout_recovery: "Arrival after observed timeout",
      timeout_end: "Silence through end of interface capture",
      timeout_ms: "Configured silence timeout (ms)",
      silence_ms: "Observed silence duration (ms)",
      timestamp_regression: "Capture timestamp moved backwards",
      xml_known: "ComID exists in active XML",
      xml_unknown: "ComID absent from active XML",
      xml_ambiguous: "Conflicting timing definitions for ComID",
      expected_length: "Fixed marshalled dataset length (bytes)",
      length_mismatch: "Declared dataset length differs from fixed XML layout",
      dataset_truncated: "Declared dataset length exceeds captured payload",
      dataset_error: "XML dataset decode issue",
    }).map(([k, v]) => [TRDP_A + k, v])
  )
);
function trdpFixedSize(t) {
  if (!t || t.off || t.marshall !== "on" || !t.layout) {
    return null;
  }
  function size(es) {
    let n = 0;
    for (const e of es) {
      if (e.children) {
        const z = size(e.children);
        if (z === null) {
          return null;
        }
        n += z;
      } else {
        if (!e.count || !XML_SIZE[e.n]) {
          return null;
        }
        n += e.count * XML_SIZE[e.n];
      }
      if (!Number.isSafeInteger(n)) {
        return null;
      }
    }
    return n;
  }
  return size(t.layout);
}
function trdpStats(values) {
  if (!values.length) {
    return {
      n: 0,
      min: null,
      mean: null,
      p50: null,
      p95: null,
      p99: null,
      max: null,
    };
  }
  const a = values.slice().sort((x, y) => x - y),
    q = (p) => a[Math.ceil(a.length * p) - 1];
  return {
    n: a.length,
    min: a[0],
    mean: a.reduce((s, v) => s + v, 0) / a.length,
    p50: q(0.5),
    p95: q(0.95),
    p99: q(0.99),
    max: a.at(-1),
  };
}
function trdpScopeKey(p) {
  return JSON.stringify([p.file, p.iface]);
}
function trdpAnalyze(events, project, ends, settings, emit) {
  const groups = new Map(),
    rows = [];
  const tolerance = settings.tolerance / 100;
  const maxGap = 1000000;
  for (const p of events) {
    if (!Number.isInteger(p.comid) || !Number.isInteger(p.seq) || p.seq < 0 || p.seq > 0xffffffff) {
      continue;
    }
    const key = JSON.stringify([
      p.file,
      p.iface,
      p.vlan,
      p.src,
      p.dst,
      p.sp,
      p.dp,
      p.comid,
      p.type,
    ]);
    let r = groups.get(key);
    if (!r) {
      const t = project.get(p.comid),
        periodic = p.type === 0x5064;
      const xmlCycle = t && !t.timingAmbiguous && t.cycle > 0 ? t.cycle / 1000 : null,
        xmlTimeout = t && !t.timingAmbiguous && t.timeout > 0 ? t.timeout / 1000 : null;
      const nominal = periodic ? (settings.cycle > 0 ? settings.cycle : xmlCycle) : null,
        timeout = periodic ? (settings.timeout > 0 ? settings.timeout : xmlTimeout) : null;
      r = {
        id: rows.length + 1,
        file: p.file,
        iface: p.iface,
        vlan: p.vlan,
        src: p.src,
        dst: p.dst,
        sp: p.sp,
        dp: p.dp,
        comid: p.comid,
        type: p.type,
        nominal,
        nominalSource: nominal === null ? "—" : settings.cycle > 0 ? "Manual" : "XML",
        timeout,
        xml: project.size ? (t ? "Known" : "Unknown") : "No XML",
        ambiguous: !!t?.timingAmbiguous,
        expected: trdpFixedSize(t),
        name: t?.name || "",
        ids: [],
        arrival: [],
        cycles: [],
        jitters: [],
        gaps: 0,
        gapEvents: 0,
        recovered: 0,
        unresolved: 0,
        gapTrackingLimited: false,
        gapRanges: [],
        gapOwners: new Map(),
        highAbs: null,
        duplicates: 0,
        backward: 0,
        resets: 0,
        largeJumps: 0,
        wraps: 0,
        bursts: 0,
        violations: 0,
        timeouts: 0,
        tailTimeout: false,
        lengthMismatch: 0,
        truncated: 0,
        datasetErrors: 0,
        timeRegressions: 0,
        first: null,
        last: null,
        previousTime: null,
        previousDelta: null,
        high: null,
        highTime: null,
        backSeq: null,
        backRun: 0,
        lastId: null,
      };
      groups.set(key, r);
      rows.push(r);
    }
    const m = { stream: r.id };
    r.ids.push(p.id);
    const time = Number.isFinite(p.ts) ? p.ts : null;
    if (time !== null) {
      r.first = r.first === null ? time : Math.min(r.first, time);
      if (r.last === null || time >= r.last) {
        r.last = time;
        r.lastId = p.id;
      }
    }
    if (r.nominal !== null) {
      m.nominal_ms = r.nominal;
    }
    if (r.timeout !== null) {
      m.timeout_ms = r.timeout;
    }
    if (project.size) {
      m.xml_known = r.xml === "Known";
      if (r.xml === "Unknown") {
        m.xml_unknown = true;
      }
      if (r.ambiguous) {
        m.xml_ambiguous = true;
      }
    }
    if (r.expected !== null) {
      m.expected_length = r.expected;
      if (p.length !== r.expected) {
        m.length_mismatch = true;
        r.lengthMismatch++;
      }
    }
    if (Number.isFinite(p.available) && p.length > p.available) {
      m.dataset_truncated = true;
      r.truncated++;
    }
    if (p.xmlError) {
      m.dataset_error = true;
      r.datasetErrors++;
    }
    let delta = null;
    if (time !== null && r.previousTime !== null) {
      delta = (time - r.previousTime) * 1000;
      if (delta < 0) {
        m.timestamp_regression = true;
        r.timeRegressions++;
        delta = null;
        r.previousDelta = null;
      } else {
        m.delta_ms = delta;
        r.arrival.push(delta);
        if (r.timeout !== null && delta > r.timeout) {
          m.timeout_gap = true;
          m.timeout_recovery = true;
          m.silence_ms = delta;
          r.timeouts++;
        }
      }
    }
    if (r.high === null) {
      r.high = p.seq;
      r.highAbs = p.seq;
      r.highTime = time;
    } else {
      const step = (p.seq - r.high) >>> 0;
      if (step === 0) {
        m.duplicate = true;
        r.duplicates++;
        r.backRun = 0;
      } else if (step < 0x80000000) {
        m.sequence_step = step;
        r.backRun = 0;
        if (step > maxGap) {
          m.large_jump = true;
          r.largeJumps++;
          r.gapRanges = [];
          r.highAbs = p.seq - step;
        } else {
          if (p.seq < r.high) {
            m.wrap = true;
            r.wraps++;
          }
          if (step > 1) {
            m.gap = step - 1;
            r.gaps += step - 1;
            r.gapEvents++;
            r.unresolved += step - 1;
            r.gapOwners.set(p.id, step - 1);
            if (r.gapRanges.length < 100000) {
              r.gapRanges.push({
                lo: r.highAbs + 1,
                hi: r.highAbs + step - 1,
                id: p.id,
              });
            } else {
              r.gapTrackingLimited = true;
              m.gap_tracking_limited = true;
            }
          } else if (time !== null && r.highTime !== null && time >= r.highTime) {
            const cycle = (time - r.highTime) * 1000;
            m.cycle_ms = cycle;
            r.cycles.push(cycle);
            if (r.nominal !== null) {
              const jitter = cycle - r.nominal;
              m.jitter_ms = jitter;
              r.jitters.push(jitter);
              if (Math.abs(jitter) > r.nominal * tolerance + 0.0005) {
                m.cycle_violation = true;
                r.violations++;
              }
            }
          }
        }
        r.high = p.seq;
        r.highAbs += step;
        r.highTime = time;
      } else {
        m.backward = true;
        r.backward++;
        const absolute = r.highAbs - ((r.high - p.seq) >>> 0);
        let l = 0,
          h = r.gapRanges.length;
        while (l < h) {
          const mid = (l + h) >>> 1;
          if (r.gapRanges[mid].hi < absolute) {
            l = mid + 1;
          } else {
            h = mid;
          }
        }
        const range = r.gapRanges[l];
        if (range && range.lo <= absolute && absolute <= range.hi) {
          m.gap_recovered = true;
          r.recovered++;
          r.unresolved--;
          r.gapOwners.set(range.id, r.gapOwners.get(range.id) - 1);
          if (range.lo === range.hi) {
            r.gapRanges.splice(l, 1);
          } else if (absolute === range.lo) {
            range.lo++;
          } else if (absolute === range.hi) {
            range.hi--;
          } else if (r.gapRanges.length < 100000) {
            const right = { lo: absolute + 1, hi: range.hi, id: range.id };
            range.hi = absolute - 1;
            r.gapRanges.splice(l + 1, 0, right);
          } else {
            range.hi = absolute - 1;
            r.gapTrackingLimited = true;
            m.gap_tracking_limited = true;
          }
        }
        r.backRun = r.backSeq !== null && (p.seq - r.backSeq) >>> 0 === 1 ? r.backRun + 1 : 1;
        r.backSeq = p.seq;
        if (r.backRun >= 3) {
          m.reset_candidate = true;
          r.resets++;
          r.high = p.seq;
          r.highAbs = p.seq;
          r.gapRanges = [];
          r.highTime = time;
          r.backRun = 0;
        }
      }
    }
    if (
      r.nominal !== null &&
      delta !== null &&
      m.sequence_step === 1 &&
      r.previousDelta !== null &&
      r.previousDelta > r.nominal * (1 + tolerance) &&
      delta < r.nominal * 0.25
    ) {
      m.burst = true;
      r.bursts++;
    }
    r.previousDelta = delta;
    r.previousTime = time;
    emit(p.id, m);
  }
  for (const r of rows) {
    for (const [id, n] of r.gapOwners) {
      if (n > 0) {
        emit(id, { gap_unresolved: n });
      }
    }
    const end = ends.get(trdpScopeKey(r));
    if (
      r.timeout !== null &&
      Number.isFinite(end) &&
      r.last !== null &&
      (end - r.last) * 1000 > r.timeout
    ) {
      r.tailTimeout = true;
      emit(r.lastId, { timeout_end: true, silence_ms: (end - r.last) * 1000 });
    }
    r.arrivalStats = trdpStats(r.arrival);
    r.cycleStats = trdpStats(r.cycles);
    r.jitterStats = trdpStats(r.jitters);
    delete r.arrival;
    delete r.cycles;
    delete r.jitters;
    delete r.previousTime;
    delete r.previousDelta;
    delete r.high;
    delete r.highTime;
    delete r.backSeq;
    delete r.backRun;
    delete r.lastId;
    delete r.highAbs;
    delete r.gapRanges;
    delete r.gapOwners;
  }
  return rows;
}
