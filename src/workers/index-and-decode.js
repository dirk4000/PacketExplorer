// Worker source is assembled from the same production functions used by the main thread.
function makeIndexWorker() {
  const code =
    [parseCapture, indexClassic, syntheticPcap, metadataBenchmark]
      .map((f) => f.toString())
      .join("\n") +
    `\nonmessage=async e=>{try{if(e.data.n){postMessage({result:metadataBenchmark(e.data.n)});return}const t=performance.now(),buf=await e.data.file.arrayBuffer(),read=performance.now()-t,start=performance.now(),idx=indexClassic(buf);postMessage({buf,idx,read,index:performance.now()-start},[buf,...(idx?idx.chunks.map(a=>a.buffer):[])])}catch(e){postMessage({error:e.message})}}`;
  const url = URL.createObjectURL(new Blob([code], { type: "text/javascript" }));
  try {
    return new Worker(url);
  } finally {
    URL.revokeObjectURL(url);
  }
}
async function readIndexed(file) {
  let w;
  try {
    w = makeIndexWorker();
    return await new Promise((resolve, reject) => {
      w.onmessage = (e) => (e.data.error ? reject(Error(e.data.error)) : resolve(e.data));
      w.onerror = (e) => reject(Error(e.message || "Index worker failed"));
      w.postMessage({ file });
    });
  } catch (e) {
    const t = performance.now(),
      buf = await file.arrayBuffer();
    return {
      buf,
      idx: null,
      read: performance.now() - t,
      index: 0,
      fallback: e.message,
    };
  } finally {
    w?.terminate();
  }
}

let decodeSettings = { workers: 0, preview: false };
try {
  const d = JSON.parse(localStorage.getItem("PacketScope.decode.v1") || "null");
  if (d && [0, 1, 2, 4, 8].includes(d.workers)) {
    decodeSettings = { workers: d.workers, preview: d.preview !== false };
  }
} catch {}
$("decodeWorkers").value = String(decodeSettings.workers);
$("decodePreview").checked = decodeSettings.preview;
function saveDecodeSettings() {
  decodeSettings = {
    workers: Number($("decodeWorkers").value),
    preview: $("decodePreview").checked,
  };
  try {
    localStorage.setItem("PacketScope.decode.v1", JSON.stringify(decodeSettings));
  } catch (e) {
    status("Performance settings not saved: " + e.message);
  }
}
$("decodeWorkers").onchange = $("decodePreview").onchange = saveDecodeSettings;
let fileSettings = { cacheMiB: 16, persist: false };
try {
  const a = JSON.parse(localStorage.getItem("PacketScope.file.v1") || "null");
  if (a && [8, 16, 32, 64].includes(a.cacheMiB)) {
    fileSettings = { cacheMiB: a.cacheMiB, persist: a.persist === true };
  }
} catch {}
$("rawCacheSize").value = String(fileSettings.cacheMiB);
$("persistIndex").checked = fileSettings.persist;
$("rawCacheSize").onchange = $("persistIndex").onchange = () => {
  fileSettings = {
    cacheMiB: Number($("rawCacheSize").value),
    persist: $("persistIndex").checked,
  };
  try {
    localStorage.setItem("PacketScope.file.v1", JSON.stringify(fileSettings));
  } catch (e) {
    status("File settings not saved: " + e.message);
  }
  for (const c of captures) {
    if (c.reader) {
      c.reader.maxBlocks = fileSettings.cacheMiB / 8;
      while (c.reader.cache.size > c.reader.maxBlocks) {
        c.reader.cache.delete(c.reader.cache.keys().next().value);
      }
    }
  }
};
async function storageRefresh() {
  let result = {
    captures: captures.map((c) => ({ name: c.name, ...c.reader?.stats() })),
    indexFiles: 0,
    indexBytes: 0,
  };
  try {
    const dir = await indexDirectory();
    for await (const [name, h] of dir.entries()) {
      if (h.kind === "file" && (name.endsWith(".idx") || name.endsWith(".ifnames.json"))) {
        if (name.endsWith(".idx")) {
          result.indexFiles++;
        }
        result.indexBytes += (await h.getFile()).size;
      }
    }
    const estimate = await navigator.storage.estimate?.();
    if (estimate) {
      result.originStorage = { usage: estimate.usage, quota: estimate.quota };
    }
  } catch (e) {
    result.OPFS = e.message;
  }
  $("storageStats").textContent = JSON.stringify(result, null, 2);
}
$("storageRefresh").onclick = storageRefresh;
$("storageClear").onclick = async () => {
  if (
    busy ||
    !confirm(
      "Delete all persistent PacketExplorer metadata indexes? Captures and profiles are retained."
    )
  ) {
    return;
  }
  try {
    const dir = await indexDirectory();
    for await (const [name, h] of dir.entries()) {
      if (h.kind === "file" && (name.endsWith(".idx") || name.endsWith(".ifnames.json"))) {
        await dir.removeEntry(name);
      }
    }
    await storageRefresh();
  } catch (e) {
    $("storageStats").textContent = e.message;
  }
};
const bitmapCache = new Map();
let bitmapBytes = 0,
  bitmapEpoch = 0;
function invalidateBitmaps() {
  bitmapCache.clear();
  bitmapBytes = 0;
  bitmapEpoch++;
}
function bitmapPut(key, bits) {
  if (bits.byteLength > 32 * 1024 * 1024) {
    return;
  }
  const old = bitmapCache.get(key);
  if (old) {
    bitmapBytes -= old.byteLength;
    bitmapCache.delete(key);
  }
  while (
    bitmapCache.size &&
    (bitmapCache.size >= 32 || bitmapBytes + bits.byteLength > 32 * 1024 * 1024)
  ) {
    const k = bitmapCache.keys().next().value;
    bitmapBytes -= bitmapCache.get(k).byteLength;
    bitmapCache.delete(k);
  }
  bitmapCache.set(key, bits);
  bitmapBytes += bits.byteLength;
}
async function evalBitmap(
  plan,
  n,
  gen,
  metrics,
  epoch = bitmapEpoch,
  local = new Map(),
  color = false,
  rowHits = null
) {
  const check = () => {
    if (gen !== filterGeneration || epoch !== bitmapEpoch || packets.length !== n) {
      throw Error("BITMAP_CANCEL");
    }
  };
  check();
  if (plan.op !== "leaf") {
    const a = await evalBitmap(plan.a, n, gen, metrics, epoch, local, color),
      b = plan.b ? await evalBitmap(plan.b, n, gen, metrics, epoch, local, color) : null;
    check();
    metrics.operations++;
    return bitmapCombine(plan.op, a, b, n);
  }
  const key = plan.key;
  let bits = rowHits ? null : local.get(key) || (!color ? bitmapCache.get(key) : null);
  if (bits) {
    metrics.hits++;
    if (bitmapCache.has(key)) {
      bitmapCache.delete(key);
      bitmapCache.set(key, bits);
    }
    return bits;
  }
  metrics.misses++;
  bits = new Uint32Array(Math.ceil(n / 32));
  let last = performance.now();
  const numeric = plan.numericColumn && bitmapNumericSource(plan, packetStores.fields, packets, n),
    compare = numeric && bitmapNumericComparator(plan.numericColumn.op, plan.numericColumn.value);
  if (compare) {
    metrics.columnLeaves = (metrics.columnLeaves || 0) + 1;
    for (let j = 0; j < Math.ceil(n / CS_SIZE); j++) {
      bitmapNumericChunk(numeric, j, n, bits, compare);
      if (performance.now() - last > 24) {
        await tick();
        check();
        last = performance.now();
      }
    }
    check();
    !color && bitmapPut(key, bits);
    local.set(key, bits);
    return bits;
  }
  let lastStream = null,
    lastDir = -1,
    lastPdus = null;
  for (let i = 0; i < n; i++) {
    const p = packets[i];
    let match;
    if (plan.rawPayload) {
      const { key, eval: run } = plan.rawPayload;
      match = false;
      let bytes;
      if (key === "opcua.value.bytes") {
        for (const id of [].concat(p.f["reassembly.message"] ?? [])) {
          const r = unifiedRows[id - 1];
          if (r?.kind !== "OPC UA Message" || r.frame !== p.id || !r.appData) {
            continue;
          }
          for (const v of uaValueByteRanges(r.appData)) {
            if (run(p.f, r.appData.subarray(v.off, v.off + v.len))) {
              match = true;
              break;
            }
          }
          if (match) {
            break;
          }
        }
      } else if (key === "tcp.reassembled.data" || key === "ip.reassembled.data") {
        for (const id of [].concat(p.f["reassembly.message"] ?? [])) {
          const r = unifiedRows[id - 1];
          if (!r || r.frame !== p.id) {
            continue;
          }
          if (key === "ip.reassembled.data" && r.kind === "IP Datagram") {
            bytes = (await fragmentPayload(r.group, captures)).data;
          } else if (key === "tcp.reassembled.data" && r.kind === "TCP PDU") {
            if (r.appData) {
              bytes = r.appData;
            } else {
              if (lastStream !== r.stream || lastDir !== r.dir) {
                lastStream = r.stream;
                lastDir = r.dir;
                lastPdus = new Map();
                const source = r.stream.packets.find((x) => streamDirection(r.stream, x) === r.dir),
                  stream = await streamParts(r.stream, captures, r.dir, true);
                if (!stream.conflict) {
                  if (r.framing?.asyncProbe) {
                    const { a } = psTcpPduInput(stream);
                    for (const x of unifiedRows) {
                      if (
                        x.kind === "TCP PDU" &&
                        x.stream === r.stream &&
                        x.dir === r.dir &&
                        x.offset >= 0 &&
                        x.offset + x.length <= a.length
                      ) {
                        lastPdus.set(
                          x.offset + ":" + x.length,
                          a.subarray(x.offset, x.offset + x.length)
                        );
                      }
                    }
                  } else {
                    for (const x of reassembledPDUs(
                      stream,
                      r.framing || r.protocol,
                      source.sp,
                      source.dp
                    ).out) {
                      lastPdus.set(x.offset + ":" + x.length, x.data);
                    }
                  }
                }
              }
              bytes = lastPdus.get(r.offset + ":" + r.length);
            }
          } else {
            continue;
          }
          if (bytes) {
            if (rowHits && run(psMessageFieldView(r, p), bytes)) {
              rowHits.add(r.id);
            }
            if (run(p.f, bytes)) {
              match = true;
              if (!rowHits) {
                break;
              }
            }
          }
        }
      } else if (
        key === "frame" ||
        key === "frame.bytes" ||
        (key === "data.data" && p.f.data) ||
        p.f[key.split(".")[0]]
      ) {
        const c = captures[p.file];
        let off = p.off,
          len = p.cap;
        if (key.endsWith(".payload") || key === "data.data") {
          off += p.payload;
          len = p.payloadEnd - p.payload;
        }
        if (len > 0) {
          if (c.buf) {
            bytes = new Uint8Array(c.buf, off, len);
          } else {
            const d = c.reader.cached(off, len) || (await c.reader.data(off, len));
            bytes = new Uint8Array(d.buffer, d.byteOffset, d.byteLength);
          }
          if (!key.endsWith(".payload") && key !== "data.data") {
            bytes = filterByteRange(key, p, bytes);
          }
          if (bytes) {
            match = run(p.f, bytes);
          }
        }
      }
    } else {
      match = plan.fn(p.f);
    }
    if (match) {
      bits[i >>> 5] |= 1 << (i & 31);
    }
    if ((i & 8191) === 8191 && performance.now() - last > 24) {
      await tick();
      check();
      last = performance.now();
    }
  }
  check();
  !color && bitmapPut(key, bits);
  local.set(key, bits);
  return bits;
}
function makeDecodeWorker(plan) {
  const code =
    $("core").textContent +
    "\nsetDecodeAs(" +
    JSON.stringify(decodeAsRules) +
    ");" +
    (plan?.entries.length
      ? "\n" + $("jsDissectorCore").textContent + "\nconst jsPlan=" + JSON.stringify(plan) + ";"
      : "\nconst jsPlan=null;") +
    `\nonmessage=e=>{try{const start=performance.now(),plugin=jsPlan?psJsWorkerDecoder(jsPlan,e.data.buf):null,{result,transfer}=decodeColumnBatch(e.data.buf,e.data.meta,plugin?.decode);postMessage({result,decodeMs:performance.now()-start,jsPackets:plugin?.count||0,dissectorProfile:plugin?.takeProfile()||[]},transfer)}catch(err){postMessage({error:err.message})}}`;
  const url = URL.createObjectURL(new Blob([code], { type: "text/javascript" }));
  try {
    return new Worker(url);
  } finally {
    URL.revokeObjectURL(url);
  }
}
async function sendDecode(w, reader, meta, firstFrame) {
  const begin = meta[0].off,
    end = meta[meta.length - 1].off + meta[meta.length - 1].cap,
    raw = await reader.packet(begin, end - begin);
  const compact = meta.map((m, i) => ({
    off: m.off - begin,
    cap: m.cap,
    len: m.len,
    link: m.link,
    ts: m.ts,
    frame: firstFrame + i,
  }));
  return new Promise((resolve, reject) => {
    let timer;
    const clean = () => {
      clearTimeout(timer);
      w.onmessage = w.onerror = w.onmessageerror = null;
    };
    timer = setTimeout(() => {
      clean();
      reject(Error("Decode-Worker Timeout"));
    }, 60000);
    w.onmessage = (e) => {
      clean();
      e.data.error ? reject(Error(e.data.error)) : resolve(e.data);
    };
    w.onerror = (e) => {
      clean();
      reject(Error(e.message || "Decode worker failed"));
    };
    w.onmessageerror = () => {
      clean();
      reject(Error("Decode worker transfer error"));
    };
    try {
      w.postMessage({ buf: raw, meta: compact }, [raw]);
    } catch (e) {
      clean();
      reject(e);
    }
  });
}
async function* parallelDecoded(c, iter, stats) {
  const n =
      decodeSettings.workers || Math.max(2, Math.min(4, (navigator.hardwareConcurrency || 4) - 1)),
    pool = [],
    queue = [];
  let exhausted = false,
    parseError = null,
    nextFrame = packets.length + 1,
    workerSetupFailed = false;
  const plan = psJsWorkerPlan(
    jsProject,
    plugins.filter((p) => p.kind === "js" && p.enabled),
    dissectorProfile.enabled
  );
  const next = async () => {
    if (exhausted) {
      return null;
    }
    try {
      const q = await iter.next();
      exhausted = q.done;
      return q.done ? null : q.value;
    } catch (e) {
      exhausted = true;
      parseError = e;
      return null;
    }
  };
  const schedule = async (w) => {
    const meta = await next();
    if (!meta) {
      return;
    }
    const firstFrame = nextFrame;
    nextFrame += meta.length;
    const job = sendDecode(w, c.reader, meta, firstFrame).then(
      (value) => ({ value }),
      (error) => ({ error })
    );
    queue.push({ w, meta, job });
  };
  try {
    if (n > 1 && c.source.size >= 512 * 1024) {
      try {
        for (let i = 0; i < n; i++) {
          pool.push(makeDecodeWorker(plan));
        }
      } catch (e) {
        for (const w of pool) {
          w.terminate();
        }
        pool.length = 0;
        workerSetupFailed = true;
        stats.fallbacks++;
        stats.warning = e.message;
      }
    }
    stats.workers = Math.max(stats.workers, pool.length);
    if (!pool.length) {
      for await (const meta of iter) {
        yield {
          meta,
          rows: null,
          jsFailed: !!plan.entries.length && workerSetupFailed,
        };
      }
      return;
    }
    for (const w of pool) {
      await schedule(w);
    }
    while (queue.length) {
      const { w, meta, job } = queue.shift(),
        r = await job;
      if (r.error) {
        stats.fallbacks++;
        stats.warning = r.error.message;
        w.terminate();
        pool.splice(pool.indexOf(w), 1);
        yield { meta, rows: null, jsFailed: !!plan.entries.length };
      } else {
        stats.batches++;
        stats.workerCpuMs += r.value.decodeMs;
        stats.jsPackets = (stats.jsPackets || 0) + (r.value.jsPackets || 0);
        if (dissectorProfile.enabled) {
          psProfileMerge(dissectorProfile, r.value.dissectorProfile || []);
        }
        yield {
          meta,
          rows: {
            fields: importColumns(r.value.result.fields),
            headers: importColumns(r.value.result.headers),
          },
        };
        await schedule(w);
      }
    }
    if (!pool.length) {
      for await (const meta of iter) {
        yield { meta, rows: null, jsFailed: !!plan.entries.length };
      }
    }
    if (parseError) {
      throw parseError;
    }
  } finally {
    for (const w of pool) {
      w.terminate();
    }
    await iter.return?.();
  }
}
// Merge transferred blocks into the global store. Stream assignment must remain in capture order.
function classicMergeBatch(batch, start, file, name, firstTime) {
  if (
    !batch.length ||
    !batch.every(
      (m) =>
        m.tsSec != null &&
        m.tsScale != null &&
        m.tsTicks == null &&
        m.interfaceKey == null &&
        !m.nativeComment
    )
  ) {
    return null;
  }
  const M = packetStores.meta,
    F = packetStores.fields,
    cols = ["off", "cap", "len", "link", "ts", "tsSec", "tsFrac", "tsScale", "file"].map((k) =>
      M.ensure(k, 0)
    ),
    number = F.ensure("frame.number", 0),
    fileName = F.ensure("frame.file", ""),
    relative = F.ensure("frame.time_relative", 0),
    source = F.ensure("frame.source_number", 0),
    hasSource = batch.some((m) => m.sourceFrame !== undefined),
    sourceMeta = hasSource ? M.ensure("sourceFrame", 0) : null;
  for (let i = 0; i < batch.length; i++) {
    const m = batch[i],
      j = start + i;
    cols[0].set(j, m.off);
    cols[1].set(j, m.cap);
    cols[2].set(j, m.len);
    cols[3].set(j, m.link);
    cols[4].set(j, m.ts);
    cols[5].set(j, m.tsSec);
    cols[6].set(j, m.tsFrac);
    cols[7].set(j, m.tsScale);
    cols[8].set(j, file);
    number.set(j, j + 1);
    fileName.set(j, name);
    relative.set(j, m.ts - firstTime);
    if (sourceMeta && m.sourceFrame !== undefined) {
      sourceMeta.set(j, m.sourceFrame);
    }
  }
  return true;
}
function mergeDecoded(m, rows, i, id, file, relative, name, bulk) {
  if (!rows) {
    return null;
  }
  const idx = id - 1,
    header = bulk ? packetStores.meta.ref(idx) : packetStores.meta.row(idx, m),
    f = packetStores.fields.ref(idx);
  if (!bulk) {
    packetStores.meta.set(header, "file", file);
    fieldSet(f, "frame.number", id);
    fieldSet(f, "frame.file", name);
    fieldSet(f, "frame.time_relative", relative);
  }
  header.id = id;
  header.f = f;
  return header;
}

function invalidatePostings() {
  postingCache.clear();
  postingCount = -1;
  invalidateBitmaps();
}
function candidates(base, text) {
  const test = exactCandidate(base) || exactCandidate(text);
  if (!test || packets.length < 10000) {
    return null;
  }
  if (postingCount !== packets.length) {
    invalidatePostings();
    postingCount = packets.length;
  }
  const [key, value] = test;
  let idx = postingCache.get(key),
    cached = !!idx;
  if (!idx) {
    if (postingCache.size >= 3) {
      postingCache.delete(postingCache.keys().next().value);
    }
    idx = buildColumnPosting(packetStores.fields, packets.length, key);
    postingCache.set(key, idx);
  }
  return { ids: idx.get(value) || new Uint32Array(0), key, cached };
}
let replayBudgetMiB = 40;
try {
  const n = Number(localStorage.getItem("PacketExplorer.replayBudgetMiB"));
  if ([10, 20, 40].includes(n)) {
    replayBudgetMiB = n;
  }
} catch {}
$("replayBudget").value = String(replayBudgetMiB);
function psReplayResources() {
  return {
    tcp: psTcpReplayCache,
    ip: psIPReplayCache,
    opcua: psUaServiceReplayCache,
    transactions: psTransactionReplay,
    js: jsProject.replay,
    ...((luaIR?.replay ?? wasmoonReplay) ? { lua: luaIR?.replay ?? wasmoonReplay } : {}),
  };
}
function psResourceReaders() {
  return captures.flatMap((c) => (c.reader ? [c.reader] : []));
}
function psCurrentResources() {
  let postingBytes = 0;
  for (const idx of postingCache.values()) {
    for (const ids of idx.values()) {
      postingBytes += ids.byteLength;
    }
  }
  return psResourceSnapshot({
    caches: psReplayResources(),
    readers: psResourceReaders(),
    receive: liveBuffer,
    columns: columnMemory(packetStores, packets.length),
    sdus: psSduCacheStats(),
    bitmapBytes,
    postingBytes,
    packets: packets.length,
    messages: unifiedRows.length,
    captureBytes: captures.reduce((n, c) => n + (c.source?.size ?? c.buf?.byteLength ?? 0), 0),
    heap: performance.memory,
  });
}
function psResourceChangeAllowed() {
  return !busy && !liveSocket && !liveLoading && !livePending() && !displayFilterRunning;
}
$("replayBudget").onchange = () => {
  if (!psResourceChangeAllowed()) {
    $("replayBudget").value = String(replayBudgetMiB);
    status("Stop live reception / wait for analysis before changing cache budget.");
    return;
  }
  const mib = Number($("replayBudget").value);
  psReplayBudgetApply(Object.values(psReplayResources()), mib);
  replayBudgetMiB = mib;
  try {
    localStorage.setItem("PacketExplorer.replayBudgetMiB", String(mib));
  } catch {}
  perfRefresh();
};
$("releaseAnalysisCaches").onclick = () => {
  if (!psResourceChangeAllowed()) {
    status("Stop live reception / wait for analysis before releasing caches.");
    return;
  }
  psReleaseResourceCaches(Object.values(psReplayResources()), psResourceReaders());
  psClearSduCaches();
  invalidatePostings();
  packetSortCache = null;
  perfRefresh();
  status("Analysis caches released. Loaded captures and packet fields retained.");
};
function perfRefresh() {
  const resources = psCurrentResources(),
    mib = (n) => (n / 1048576).toFixed(2);
  $("perfResourceSummary").textContent =
    "Replay: " +
    mib(resources.replay.estimatedBytes) +
    " / " +
    mib(resources.replay.limitBytes) +
    " MiB · Raw reader cache: " +
    mib(resources.rawReaderCacheBytes) +
    " MiB" +
    (resources.warnings.length ? " · " + resources.warnings.join(" ") : "");
  $("perfLast").textContent = JSON.stringify(
    {
      ...perfStats,
      columnStore: resources.columns,
      sduCache: resources.sdus,
      resources,
    },
    null,
    2
  );
  $("perfResults").textContent = perfResults
    .map(
      (r) =>
        `${fmt(r.n)} packets · ${(r.rawBytes / 1048576).toFixed(1)} MiB PCAP\nIterator: ${r.legacy.toFixed(1)} ms | Index: ${r.packed.toFixed(1)} ms | Index-Scan: ${r.scan.toFixed(1)} ms\nIndex: ${(r.indexBytes / 1048576).toFixed(1)} MiB · ${(r.indexBytes / r.n).toFixed(2)} B/Packet · ${(r.n / (r.packed / 1000)).toFixed(0)} packets/s (index construction only)`
    )
    .join("\n\n");
}
document.addEventListener("visibilitychange", () => {
  if (
    document.visibilityState !== "visible" &&
    perfStats.filterInteraction?.frameState === "pending"
  ) {
    perfStats.filterInteraction.frameState = "hidden";
  }
});
$("perfRefreshMetrics").onclick = perfRefresh;
$("perfOpen").onclick = () => {
  perfRefresh();
  $("perfDialog").showModal();
  storageRefresh();
};
$("perfClose").onclick = () => $("perfDialog").close();
function stopBench() {
  benchWorker?.terminate();
  benchWorker = null;
  $("perfRun").disabled = false;
  $("perfColumnRun").disabled = false;
  $("perfBitmapRun").disabled = false;
  $("perfStop").disabled = true;
}
$("perfStop").onclick = () => {
  stopBench();
  perfRefresh();
  if ($("perfBitmapResults").textContent.includes("running")) {
    $("perfBitmapResults").textContent = "Canceled.";
  }
  if ($("perfColumnResults").textContent.includes("running")) {
    $("perfColumnResults").textContent = "Canceled.";
  }
};
$("perfRun").onclick = () => {
  if (benchWorker) {
    return;
  }
  try {
    benchWorker = makeIndexWorker();
    $("perfRun").disabled = true;
    $("perfColumnRun").disabled = true;
    $("perfBitmapRun").disabled = true;
    $("perfStop").disabled = false;
    $("perfResults").textContent += "\nBenchmark running in worker …";
    benchWorker.onmessage = (e) => {
      if (e.data.result) {
        perfResults.push(e.data.result);
        stopBench();
        perfRefresh();
      } else {
        stopBench();
        $("perfResults").textContent = "Error: " + e.data.error;
      }
    };
    benchWorker.onerror = (e) => {
      stopBench();
      $("perfResults").textContent = "Worker error: " + e.message;
    };
    benchWorker.postMessage({ n: Number($("perfN").value) });
  } catch (e) {
    stopBench();
    $("perfResults").textContent = e.message;
  }
};
$("perfExport").onclick = () =>
  download(
    "packetexplorer-performance.json",
    JSON.stringify(
      {
        version: "0.14.0-preview.9",
        platform: navigator.userAgent,
        measurements: perfStats,
        columnStore: columnMemory(packetStores, packets.length),
        benchmarks: perfResults,
        columnBenchmarks: columnResults,
        bitmapBenchmarks: bitmapResults,
      },
      null,
      2
    ),
    "application/json"
  );

function columnDecodeBenchmark(n, mode) {
  const buf = syntheticPcap(n),
    list = [],
    tr = transportIndex(),
    stores = mode === "packed" ? newPacketStores() : null;
  let i = 0;
  const start = performance.now();
  for (const m of parseCapture(buf)) {
    const x = decode(buf, m);
    Object.assign(x.f, {
      "frame.number": ++i,
      "frame.file": "bench.pcap",
      "frame.time_relative": m.ts - 1780000000,
    });
    const p = stores ? packRow(stores, m, x, i, 0) : Object.assign(m, x, { id: i, file: 0 });
    tr.add(p);
    list.push(p);
  }
  const buildMs = performance.now() - start,
    fn = compileFilter(
      "udp.dstport == 17224 && frame.len == 42",
      new Set(Object.keys(BASE_FIELDS))
    ),
    scans = [];
  let matches = 0;
  for (let j = 0; j < 5; j++) {
    const t = performance.now();
    matches = 0;
    for (const p of list) {
      if (fn(p.f)) {
        matches++;
      }
    }
    scans.push(performance.now() - t);
  }
  if (matches !== n) {
    throw Error("Filter result mismatch");
  }
  return {
    n,
    mode,
    buildMs,
    scans,
    medianScanMs: scans.slice().sort((a, b) => a - b)[2],
    matches,
    rawBytes: buf.byteLength,
    columnStore: stores ? columnMemory(stores, n) : null,
  };
}
$("perfColumnRun").onclick = () => {
  if (benchWorker) {
    return;
  }
  const n = Number($("perfColumnN").value),
    results = [];
  const launch = (mode) => {
    const code =
      $("core").textContent +
      "\n" +
      columnDecodeBenchmark.toString() +
      `\nonmessage=e=>{try{postMessage({result:columnDecodeBenchmark(e.data.n,e.data.mode)})}catch(err){postMessage({error:err.message})}}`;
    const url = URL.createObjectURL(new Blob([code], { type: "text/javascript" }));
    try {
      benchWorker = new Worker(url);
    } finally {
      URL.revokeObjectURL(url);
    }
    benchWorker.onmessage = (e) => {
      if (e.data.error) {
        stopBench();
        $("perfColumnResults").textContent = "Error: " + e.data.error;
        return;
      }
      results.push(e.data.result);
      benchWorker.terminate();
      benchWorker = null;
      if (mode === "old") {
        try {
          launch("packed");
        } catch (err) {
          stopBench();
          $("perfColumnResults").textContent = err.message;
        }
        return;
      }
      columnResults.push({ n, old: results[0], packed: results[1] });
      stopBench();
      $("perfColumnResults").textContent = columnResults
        .map(
          (r) =>
            `${fmt(r.n)} packets · Old build ${r.old.buildMs.toFixed(1)} ms / new ${r.packed.buildMs.toFixed(1)} ms\nOld median filter ${r.old.medianScanMs.toFixed(1)} ms / new ${r.packed.medianScanMs.toFixed(1)} ms · ${fmt(r.packed.matches)} matches\nNew typed arrays: ${r.packed.columnStore.typedBytesPerPacket.toFixed(1)} B/Packet (excluding remaining heap)`
        )
        .join("\n\n");
    };
    benchWorker.onerror = (e) => {
      stopBench();
      $("perfColumnResults").textContent = "Worker error: " + e.message;
    };
    benchWorker.postMessage({ n, mode });
  };
  $("perfRun").disabled = $("perfColumnRun").disabled = true;
  $("perfBitmapRun").disabled = true;
  $("perfStop").disabled = false;
  $("perfColumnResults").textContent = "Comparison running in separate workers …";
  try {
    launch("old");
  } catch (e) {
    stopBench();
    $("perfColumnResults").textContent = e.message;
  }
};

$("perfBitmapRun").onclick = () => {
  if (benchWorker) {
    return;
  }
  const code =
      $("core").textContent +
      `\nonmessage=e=>{try{postMessage({result:bitmapBenchmark(e.data.n)})}catch(err){postMessage({error:err.message})}}`,
    url = URL.createObjectURL(new Blob([code], { type: "text/javascript" }));
  try {
    benchWorker = new Worker(url);
    $("perfRun").disabled = $("perfColumnRun").disabled = $("perfBitmapRun").disabled = true;
    $("perfStop").disabled = false;
    $("perfBitmapResults").textContent = "Bitmap benchmark running …";
    benchWorker.onmessage = (e) => {
      stopBench();
      if (e.data.error) {
        $("perfBitmapResults").textContent = e.data.error;
        return;
      }
      bitmapResults.push(e.data.result);
      $("perfBitmapResults").textContent = bitmapResults
        .map(
          (r) =>
            `${fmt(r.n)} packets · ${fmt(r.bytesPerMask)} Byte/Bitmap · ${fmt(r.matches)} matches\nLogical operations (median): ${r.medianMs.toFixed(2)} ms · Match iteration: ${r.enumerateMs.toFixed(2)} ms`
        )
        .join("\n\n");
    };
    benchWorker.onerror = (e) => {
      stopBench();
      $("perfBitmapResults").textContent = e.message;
    };
    benchWorker.postMessage({ n: Number($("perfBitmapN").value) });
  } catch (e) {
    stopBench();
    $("perfBitmapResults").textContent = e.message;
  } finally {
    URL.revokeObjectURL(url);
  }
};

let config = defaultConfig(),
  storageWarning = "";
try {
  const raw = localStorage.getItem(configKey);
  if (raw) {
    const c = migrateConfig(JSON.parse(raw));
    validateConfig(c);
    config = c;
  }
} catch (e) {
  storageWarning = "Configuration could not be loaded: " + e.message;
}
setDecodeAs(config.decodeAs ?? []);
const uaIndexedCatalog = new Map();
let registry = compileRegistry(config, luaFields),
  colorRules = [];
const profile = () => config.profiles.find((p) => p.id === config.active);
const fields = () => registry.known;
