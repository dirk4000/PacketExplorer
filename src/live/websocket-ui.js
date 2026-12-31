// Owns the browser-side WebSocket capture lifecycle and its bounded receive buffer.
let liveSocket = null,
  liveBuffer = null,
  liveState = "Idle",
  liveDetail = "",
  liveName = "",
  liveMessages = 0,
  liveRejected = 0,
  liveTimer = 0,
  liveSerial = 0,
  liveAutoMode = false,
  liveCursor = {
    offset: 0,
    records: 0,
    le: true,
    section: null,
    interfaces: [],
  },
  liveChunkNo = 0,
  livePumpTimer = 0,
  liveLoading = false,
  liveFailed = false,
  liveDelay = 100,
  liveCaptureId = null,
  livePumpAt = 0,
  liveAnalysis = new LiveAnalysisCadence(),
  liveLatency = new LiveLatencyStats();
function liveBytesPending() {
  return (
    liveAutoMode &&
    !liveFailed &&
    !!liveBuffer &&
    liveBuffer.records > 0 &&
    liveBuffer.complete > liveCursor.offset
  );
}
function livePending() {
  return liveBytesPending() || (liveAutoMode && !liveFailed && liveAnalysis.pending);
}
function liveSchedule(delay = liveDelay) {
  if (!livePending() || liveLoading || (liveSocket && $("livePause").checked)) {
    return;
  }
  const now = performance.now(),
    wait = liveBytesPending() ? delay : Math.max(delay, liveAnalysis.wait(now, !!liveSocket)),
    at = now + wait;
  if (livePumpTimer && livePumpAt <= at) {
    return;
  }
  if (livePumpTimer) {
    clearTimeout(livePumpTimer);
  }
  livePumpAt = at;
  livePumpTimer = setTimeout(() => {
    livePumpTimer = 0;
    livePumpAt = 0;
    void livePump();
  }, wait);
}
function liveRange(old, full, follow) {
  if (!full) {
    return old;
  }
  if (!old || !follow) {
    return old || full.slice();
  }
  const span = Math.min(old[1] - old[0], full[1] - full[0]);
  return [full[1] - span, full[1]];
}
function livePlotContext(ctx) {
  if (!ctx) {
    return null;
  }
  return {
    ...ctx,
    rows: navContext({
      corrected: ctx.corrected,
      domain: ctx.domain.map((t) => t + ctx.origin),
      cursors: (ctx.cursors || [null, null]).map((t) => (t == null ? null : t + ctx.origin)),
      ct: ctx.ct,
    }).rows,
  };
}
async function liveRefreshPlots() {
  const follow = $("liveFollow").checked;
  if ($("ctDialog").open) {
    const old = ctDomain(),
      cursors = ctCursors.slice();
    await ctBuild();
    if (!$("ctDialog").open) {
      return;
    }
    ctCursors = cursors;
    const [a, b] = cursors;
    $("ctCursor").textContent =
      "A: " +
      (a == null ? "—" : ctTime(a)) +
      " · B: " +
      (b == null ? "—" : ctTime(b)) +
      (a != null && b != null ? " · Δ " + ((b - a) * 1000).toFixed(3) + " ms" : "");
    const range = liveRange(old, ctDomain(), follow);
    if (range) {
      ctZoomRange(...range);
    }
    ctDraw();
  } else if ($("timelineDialog").open) {
    const ctx = (tlClockContext = livePlotContext(tlClockContext)),
      defs = [...new Set(tlSeries.map((t) => t.d))],
      data = tlBuild(
        defs,
        ctx?.rows ?? (tlEvent ? view.filter((p) => p.file === tlEvent.file) : view),
        ctx
      );
    tlSeries = data.tracks;
    tlFull = data.domain;
    tlDomain = liveRange(tlDomain, tlFull, follow);
    if (tlFull && tlDomain) {
      tlFull = [Math.min(tlFull[0], tlDomain[0]), Math.max(tlFull[1], tlDomain[1])];
    }
    tlMount();
    tlDraw();
  } else if ($("dashboardDialog").open) {
    const ctx = (dashClockContext = livePlotContext(dashClockContext));
    let lo = Infinity,
      hi = -Infinity;
    for (const row of dashSeries) {
      row.points = [];
      for (const p of ctx?.rows ?? view) {
        const x = sharedPlotTime(p, ctx),
          y = p.f[row.d.field];
        if (Number.isFinite(x) && Number.isFinite(y)) {
          row.points.push({ x, y, id: p.id, file: p.file });
          lo = Math.min(lo, x);
          hi = Math.max(hi, x);
        }
      }
      if (ctx) {
        row.points.sort((a, b) => a.x - b.x || a.id - b.id);
      }
    }
    dashFull = Number.isFinite(lo) ? (lo === hi ? [lo - 0.0005, hi + 0.0005] : [lo, hi]) : null;
    dashDomain = liveRange(dashDomain, dashFull, follow);
    if (dashFull && dashDomain) {
      dashFull = [Math.min(dashFull[0], dashDomain[0]), Math.max(dashFull[1], dashDomain[1])];
    }
    drawDashboard();
  }
}
async function livePump() {
  if (!livePending() || liveLoading || (liveSocket && $("livePause").checked)) {
    return;
  }
  if (
    busy ||
    bundleBusy ||
    displayFilterRunning ||
    document.querySelector(
      "dialog[open]:not(#liveDialog):not(#ctDialog):not(#timelineDialog):not(#dashboardDialog)"
    ) ||
    ($("ctDialog").open && $("ctApply").disabled)
  ) {
    liveSchedule(Math.min(liveDelay, 250));
    return;
  }
  liveLoading = true;
  liveRender();
  try {
    if (liveBytesPending()) {
      const batchStart = performance.now(),
        batch = liveBuffer.nextBatch(liveCursor),
        end = batch.offset,
        records = batch.records,
        count = records - liveCursor.records,
        old = liveCaptureId === null ? null : captures[liveCaptureId];
      if (liveCaptureId !== null && (!old?.liveMeta || old.source.size !== liveCursor.offset)) {
        throw Error("Live capture no longer exists");
      }
      const analyze = liveAnalysis.shouldAnalyze(
          performance.now(),
          !!liveSocket,
          end === liveBuffer.complete
        ),
        from = packets.length,
        analysisFrom = liveAnalysis.firstUnanalyzed ?? from;
      const file = new File(
          [...(old ? [old.source] : []), ...liveBuffer.rangeParts(liveCursor.offset, end)],
          liveName + "." + liveBuffer.format,
          { type: "application/octet-stream" }
        ),
        id = liveCaptureId ?? captures.length;
      const result = await loadCaptureFiles([file], {
        skipTimeFilter: true,
        preserveView: true,
        appendToCapture: liveCaptureId,
        live: true,
        deferUnified: !analyze,
        analysisFrom,
      });
      if (!result || result.errors.length || result.added !== count) {
        throw Error(
          `Chunk import loaded ${result?.added ?? 0} of ${count} packets. ${(result?.errors || []).join(" | ")} Save the original buffer; automatic append stopped to avoid duplicates.`
        );
      }
      liveCaptureId = id;
      liveCursor = { offset: end, records };
      liveBuffer.releaseCommitted(file, end);
      liveAnalysis.appendedBatch(records, from, performance.now());
      if (analyze && count) {
        liveAnalysis.complete(
          records,
          (perfStats.load?.unifiedMs ?? 0) + (perfStats.load?.ipAnalysisMs ?? 0),
          performance.now()
        );
      } else if (count) {
        liveAnalysis.deferredBatches++;
      }
      const filterStages = perfStats.filter;
      liveChunkNo++;
      await flushDisplayFilter();
      if ($("liveFollow").checked && view.length) {
        const latest = view.findLast((p) => p.file === id),
          ordered = packetDisplayView(),
          last = latest ? ordered.indexOf(latest) : -1;
        if (last >= 0) {
          if (config.navigation.enabled) {
            const target = Math.floor(last / config.navigation.size);
            if (target !== page) {
              page = target;
              renderPage();
            }
          }
          const row = grid.get?.(ordered[last].id, true);
          if (Number.isInteger(row)) {
            grid.scrollIntoView?.(row);
          }
        }
      }
      liveLatency.commit(records, batchStart, performance.now(), filterStages);
    } else if (liveAnalysis.pending && liveAnalysis.wait(performance.now(), !!liveSocket) === 0) {
      const start = performance.now();
      setBusy(true, true);
      try {
        if (analysisOn("ip") && liveAnalysis.firstUnanalyzed !== null) {
          await indexIPReassembly(liveAnalysis.firstUnanalyzed, true);
        }
        await indexUnified({ appendOnly: true });
        liveAnalysis.complete(liveCursor.records, performance.now() - start, performance.now());
        await refreshLivePacketFilter(false, true);
      } finally {
        setBusy(false);
      }
    }
    try {
      await liveRefreshPlots();
    } catch (e) {
      liveDetail = "Plot refresh: " + e.message;
    }
  } catch (e) {
    liveFailed = true;
    liveDetail = "Live append error: " + e.message;
    liveClose(liveDetail);
  } finally {
    await flushDisplayFilter();
    liveLoading = false;
    liveRender();
    const backlog =
      liveBytesPending() &&
      (liveBuffer.records - liveCursor.records >= 8192 ||
        liveBuffer.complete - liveCursor.offset >= 8 * 1024 * 1024);
    liveSchedule(liveSocket ? (backlog ? 50 : liveBytesPending() ? liveDelay : 0) : 0);
  }
}

function liveRender() {
  const b = liveBuffer,
    active = !!liveSocket;
  const latency = liveLatency.summary(),
    ms = (n) => (Number.isFinite(n) ? n.toFixed(1) + " ms" : "—"),
    age = liveLatency.oldest(performance.now());
  $("liveTimingPanel").hidden = !(liveAutoMode && b);
  $("liveTiming").textContent = latency.samples
    ? `Last ${ms(latency.last.total)} · Avg ${ms(latency.average)} · P95 ${ms(latency.p95)} · P99 ${ms(latency.p99)} · Max ${ms(latency.max)} (${latency.samples} batches)`
    : "Waiting for the first grid update…";
  $("liveTimingStages").textContent =
    `Backlog ${fmt(Math.max(0, (b?.records || 0) - liveCursor.records))} packets · oldest pending ${ms(age)}${latency.last ? ` · last queue ${ms(latency.last.queue)} · processing ${ms(latency.last.processing)} · filter ${ms(latency.last.filter)} (scan ${ms(latency.last.scan)}, grid ${ms(latency.last.grid)}${latency.last.mode ? ", " + latency.last.mode : ""})` : ""}${liveLatency.manual ? ` · last Apply ${ms(liveLatency.manual.total)} (queue ${ms(liveLatency.manual.queue)})` : ""}${latency.coalesced ? " · high-backlog receipt times conservatively coalesced" : ""}`;
  $("liveState").textContent = liveState;
  $("liveInfo").textContent = liveDetail;
  $("liveCounts").textContent = b
    ? `${fmt(b.records)} complete packets · ${fmt(b.size)} bytes received · ${fmt(b.size - b.complete)} trailing bytes · ${fmt(b.releasedBytes)} duplicate buffer bytes released · ${(b.stats().allocatedReceiveBytes / 1048576).toFixed(1)} MiB receive arrays · ${((b.committed?.size || 0) / 1048576).toFixed(1)} MiB committed raw · ${fmt(liveMessages)} accepted messages${liveRejected ? " · " + fmt(liveRejected) + " rejected messages" : ""}${b.format ? " · " + b.format.toUpperCase() : ""}`
    : "No capture received";
  const pending = liveLoading || livePending();
  $("liveConnect").disabled = active || pending || busy;
  $("liveAppend").disabled = active || pending;
  $("liveInterval").disabled = active || pending;
  $("liveAnalysisMode").disabled = active || pending;
  $("liveAuto").disabled = active || pending || $("liveAppend").checked;
  $("liveAppendInfo").textContent =
    liveAutoMode && b
      ? `${fmt(liveCursor.records)} packets appended · ${fmt(Math.max(0, b.records - liveCursor.records))} not appended · ${fmt(liveChunkNo)} chunks${liveLoading ? " · loading…" : ""}${liveSocket && $("livePause").checked ? " · display paused" : ""}${liveFailed ? " · stopped after error" : ""}. Analysis: ${fmt(liveAnalysis.analyzed)} / ${fmt(liveCursor.records)} appended packets${liveAnalysis.pending ? " (snapshot pending)" : ""} · ${fmt(liveAnalysis.fullRuns)} full passes · ${fmt(liveAnalysis.deferredBatches)} deferred batches${liveAnalysis.fullRuns ? " · last analysis " + liveAnalysis.lastMs.toFixed(0) + " ms" : ""}. One logical capture per connection.`
      : "Live append loads only new complete packets into one logical capture. Close this dialog to watch the packet list.";
  const led = $("liveLed"),
    connected = active && liveSocket.readyState === WebSocket.OPEN && liveState === "Receiving",
    state =
      liveFailed ||
      !!b?.error ||
      liveRejected > 0 ||
      liveState === "Error" ||
      (!active && /connection interrupted|connection error/i.test(liveDetail))
        ? "error"
        : connected
          ? "connected"
          : active && liveState === "Connecting"
            ? "connecting"
            : "disconnected";
  led.hidden = !(active || liveBuffer || liveFailed || liveState === "Error");
  if (led.dataset.state !== state) {
    led.dataset.state = state;
    led.title = "WebSocket " + state + " · click for controls";
    led.setAttribute("aria-label", "WebSocket " + state + " · open controls");
  }
  const scroll = $("packetAutoScroll");
  scroll.hidden = !liveAutoMode || !active || liveFailed;
  const following = $("liveFollow").checked;
  scroll.setAttribute("aria-pressed", String(following));
  scroll.textContent = following ? "Auto-scroll: on" : "Auto-scroll: off";
  const badge = $("liveBadge");
  badge.hidden = !(liveAutoMode && b && (active || pending || liveFailed));
  badge.textContent = liveFailed
    ? "Live append error"
    : `Live · ${fmt(liveCursor.records)} / ${fmt(b?.records || 0)} packets${liveAnalysis.pending ? " · analysis pending (" + fmt(liveAnalysis.appended - liveAnalysis.analyzed) + " packets)" : ""}${latency.last ? " · last grid " + Math.round(latency.last.total) + " ms" : ""}`;
  badge.title = liveFailed
    ? liveDetail
    : "WebSocket live source · " +
      (latency.samples
        ? "last browser grid update " + ms(latency.last.total) + " · P95 " + ms(latency.p95) + " · "
        : "") +
      "click for controls";
  for (const el of document.querySelectorAll(".liveFollowControl,.livePauseControl")) {
    el.hidden = !liveAutoMode || !active || liveFailed;
    if (el.classList.contains("liveFollowControl")) {
      el.setAttribute("aria-pressed", String($("liveFollow").checked));
      el.textContent = $("liveFollow").checked ? "Follow live: on" : "Follow live: off";
    } else {
      el.textContent = $("livePause").checked ? "Resume live" : "Pause live";
    }
  }
  $("liveStop").disabled = !active;
  $("liveUrl").disabled = active || pending;
  $("liveLimit").disabled = active || pending;
  $("liveRecordLimit").disabled = active || pending;
  $("liveImport").disabled = liveAutoMode || active || !b?.records || busy;
  $("liveSnapshot").disabled = liveAutoMode || !b?.records || busy;
  $("liveSave").disabled = !b?.records;
  $("liveDiscard").disabled = active || pending || !b;
}
function liveRefresh() {
  if (!liveTimer) {
    liveTimer = setTimeout(() => {
      liveTimer = 0;
      liveRender();
    }, 150);
  }
}
function liveClose(reason) {
  const s = liveSocket;
  if (!s) {
    return;
  }
  liveState = "Stopping";
  liveDetail = reason;
  try {
    s.close();
  } catch (e) {
    liveSocket = null;
    liveState = "Stopped";
    liveDetail += " · " + e.message;
    liveSchedule(0);
  }
  liveRender();
}
function liveConnect() {
  if (liveSocket || busy || liveLoading || livePending()) {
    return;
  }
  try {
    const u = new URL($("liveUrl").value.trim());
    if (!["ws:", "wss:"].includes(u.protocol) || u.username || u.password || u.hash) {
      throw Error("Enter a ws:// or wss:// URL without credentials or fragment");
    }
    if (
      liveBuffer?.size &&
      !confirm("Replace the received capture buffer? Save or import it first if needed.")
    ) {
      return;
    }
    liveBuffer = new CaptureStreamBuffer(
      Number($("liveLimit").value) * 1048576,
      1048576,
      Number($("liveRecordLimit").value)
    );
    liveMessages = liveRejected = 0;
    liveAutoMode = $("liveAppend").checked;
    liveDelay = Number($("liveInterval").value);
    liveAnalysis = new LiveAnalysisCadence($("liveAnalysisMode").value, liveDelay);
    liveLatency = new LiveLatencyStats();
    liveCursor = {
      offset: 0,
      records: 0,
      le: true,
      section: null,
      interfaces: [],
    };
    liveChunkNo = 0;
    liveCaptureId = null;
    liveFailed = false;
    $("livePause").checked = false;
    liveName =
      "websocket-" +
      u.hostname.replace(/[^a-zA-Z0-9._-]/g, "_") +
      "-" +
      new Date().toISOString().replace(/[:.]/g, "-") +
      "-" +
      ++liveSerial;
    liveState = "Connecting";
    liveDetail = "Waiting for binary PCAP / PCAPNG bytes";
    const s = new WebSocket(u.href);
    liveSocket = s;
    s.binaryType = "arraybuffer";
    s.onopen = () => {
      if (liveSocket !== s) {
        return;
      }
      liveState = "Receiving";
      liveRender();
    };
    s.onmessage = (e) => {
      if (liveSocket !== s || liveState === "Stopping") {
        return;
      }
      const receivedAt = performance.now();
      try {
        if (!(e.data instanceof ArrayBuffer)) {
          throw Error("Text messages are not capture bytes");
        }
        liveBuffer.append(new Uint8Array(e.data));
        liveLatency.receive(liveBuffer.records, receivedAt);
        liveMessages++;
        liveRefresh();
        liveSchedule();
        if (liveBuffer.records >= liveBuffer.recordLimit) {
          liveClose("Packet limit reached; complete prefix retained");
        } else if (liveBuffer.size >= liveBuffer.limit) {
          liveClose("Receive buffer limit reached; complete prefix retained");
        }
      } catch (e) {
        liveLatency.receive(liveBuffer.records, receivedAt);
        liveRejected++;
        liveClose(e.message);
      }
    };
    s.onerror = () => {
      if (liveSocket !== s) {
        return;
      }
      liveDetail = "WebSocket connection error (check URL, server, TLS and browser policy)";
      liveRefresh();
    };
    s.onclose = (e) => {
      if (liveSocket !== s) {
        return;
      }
      liveSocket = null;
      const stopping = liveState === "Stopping";
      liveState = "Stopped";
      liveDetail =
        (liveFailed
          ? liveDetail + " · "
          : stopping
            ? liveDetail + " · "
            : e.wasClean
              ? "Server closed · "
              : "Connection interrupted · ") +
        "Close code " +
        e.code +
        (liveBuffer.size > liveBuffer.complete
          ? " · Incomplete trailing bytes excluded from capture"
          : "");
      liveRender();
      if (liveAutoMode) {
        clearTimeout(livePumpTimer);
        livePumpTimer = 0;
        livePumpAt = 0;
        liveSchedule(0);
      } else if (
        !stopping &&
        !liveRejected &&
        e.wasClean &&
        $("liveAuto").checked &&
        liveBuffer.records &&
        !busy &&
        !bundleBusy &&
        $("liveDialog").open
      ) {
        liveImport(false);
      }
    };
    liveRender();
  } catch (e) {
    liveState = "Error";
    liveDetail = e.message;
    liveRender();
  }
}
async function liveImport(snapshot) {
  if (liveAutoMode || busy || bundleBusy || !liveBuffer?.records || (!snapshot && liveSocket)) {
    return;
  }
  try {
    const file = liveBuffer.file(liveName + (snapshot ? "-snapshot-" + liveBuffer.records : ""));
    $("liveDialog").close();
    await loadCaptureFiles([file], { replace: false });
  } catch (e) {
    liveDetail = e.message;
    liveRender();
    status("WebSocket capture: " + e.message);
  }
}
$("liveOpen").onclick =
  $("liveBadge").onclick =
  $("liveLed").onclick =
    () => {
      if (!$("liveDialog").open && !document.querySelector("dialog[open]")) {
        liveRender();
        $("liveDialog").showModal();
      }
    };
$("liveAppend").onchange = liveRender;
$("livePause").onchange = () => {
  liveRender();
  liveSchedule(0);
};
$("liveFollow").onchange = liveRender;
$("packetAutoScroll").onclick = () => {
  $("liveFollow").click();
};
for (const el of document.querySelectorAll(".livePauseControl")) {
  el.onclick = () => {
    $("livePause").click();
  };
}
for (const el of document.querySelectorAll(".liveFollowControl")) {
  el.onclick = () => {
    $("liveFollow").click();
  };
}
$("liveConnect").onclick = liveConnect;
$("liveStop").onclick = () => liveClose("Stopped by user");
$("liveImport").onclick = () => liveImport(false);
$("liveSnapshot").onclick = () => liveImport(true);
$("liveSave").onclick = () => {
  try {
    const f = liveBuffer.file(liveName);
    download(f.name, f, "application/octet-stream");
  } catch (e) {
    liveDetail = e.message;
    liveRender();
  }
};
$("liveDiscard").onclick = () => {
  if (!liveSocket && !liveLoading && !livePending() && confirm("Discard the receive buffer?")) {
    liveBuffer = null;
    liveAutoMode = false;
    liveAnalysis = new LiveAnalysisCadence();
    liveLatency = new LiveLatencyStats();
    liveFailed = false;
    liveState = "Idle";
    liveDetail = "";
    liveRender();
  }
};
$("liveHide").onclick = () => {
  $("liveDialog").close();
};
