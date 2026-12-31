// Boolean plans preserve the existing compiler's comparison semantics. Named filters expand into shared leaves.
function bitmapLeaf(fn, tokens) {
  fn.plan = { op: "leaf", key: JSON.stringify(tokens), fn };
  return fn;
}
// RC95: only homogeneous scalar numeric columns can bypass general field readers.
// Column references are positional (packets[i] is physical frame i+1); fallback
// on aliases, exceptions, custom protocol predicates, raw fields and nonnumeric data.
function bitmapNumericSource(plan, store, packets, n) {
  const spec = plan?.numericColumn;
  if (!spec || !store || !n || packets.length !== n) {
    return null;
  }
  const { key } = spec,
    c = store.columns.get(key);
  if (!c || !["u16", "u32", "f64"].includes(c.kind) || c.extra.size) {
    return null;
  }
  // Canonical readers may return reconstructed values in preference to physical
  // values, or as a fallback. Conservatively disable the fast path if either alias exists.
  if (
    !/^(?:pdu|reassembled|reassembly|virtual|filter)\./.test(key) &&
    (store.columns.has("pdu." + key) || store.columns.has("reassembled." + key))
  ) {
    return null;
  }
  const first = packets[0]?.f,
    last = packets[n - 1]?.f;
  if (
    first?.[CS_STORE] !== store ||
    first[CS_ROW] !== 0 ||
    last?.[CS_STORE] !== store ||
    last[CS_ROW] !== n - 1
  ) {
    return null;
  }
  return c;
}
function bitmapNumericComparator(op, value) {
  switch (op) {
    case "==":
    case "===":
      return (x) => x === value;
    case "!=":
    case "!==":
      return (x) => x !== value;
    case ">":
      return (x) => x > value;
    case ">=":
      return (x) => x >= value;
    case "<":
      return (x) => x < value;
    case "<=":
      return (x) => x <= value;
    default:
      return null;
  }
}
function bitmapNumericChunk(column, chunkId, n, bits, compare) {
  const c = column.chunks[chunkId];
  if (!c) {
    return;
  }
  const start = chunkId * CS_SIZE,
    count = Math.min(CS_SIZE, n - start),
    data = c.data,
    valid = c.valid;
  // Chunk boundaries are word-aligned, and each word is assembled once.
  for (let i = 0; i < count; ) {
    let word = 0,
      limit = Math.min(32, count - i),
      j = 0;
    for (; j < limit; j++) {
      if (valid[i + j] === 1 && compare(data[i + j])) {
        word |= 1 << j;
      }
    }
    bits[(start + i) >>> 5] = word;
    i += limit;
  }
}
function bitmapLogic(op, a, b) {
  const fn = op === "not" ? (f) => !a(f) : op === "and" ? (f) => a(f) && b(f) : (f) => a(f) || b(f);
  fn.plan = { op, a: a.plan, b: b?.plan };
  return fn;
}
function bitmapMaskLast(bits, n) {
  if (bits.length && n & 31) {
    bits[bits.length - 1] &= 0xffffffff >>> (32 - (n & 31));
  }
  return bits;
}
function bitmapCombine(op, a, b, n) {
  const out = new Uint32Array(a.length);
  for (let i = 0; i < out.length; i++) {
    out[i] = op === "not" ? ~a[i] : op === "and" ? a[i] & b[i] : a[i] | b[i];
  }
  return bitmapMaskLast(out, n);
}
function bitmapBenchmark(n) {
  const words = Math.ceil(n / 32),
    a = new Uint32Array(words),
    b = new Uint32Array(words),
    c = new Uint32Array(words);
  for (let i = 0; i < words; i++) {
    a[i] = 0x55555555;
    b[i] = 0x33333333;
    c[i] = 0x0000ffff;
  }
  for (const m of [a, b, c]) {
    bitmapMaskLast(m, n);
  }
  let timings = [],
    out;
  for (let j = 0; j < 7; j++) {
    const t = performance.now();
    out = bitmapCombine("and", bitmapCombine("or", a, b, n), bitmapCombine("not", c, null, n), n);
    timings.push(performance.now() - t);
  }
  let count = 0,
    t = performance.now();
  for (const id of bitmapIds(out)) {
    if (id >= n) {
      throw Error("Bitmap tail out of range");
    }
    count++;
  }
  const enumerateMs = performance.now() - t,
    expected =
      Math.floor(n / 32) * 12 +
      Array.from({ length: n % 32 }, (_, i) => i).filter(
        (i) => i >= 16 && (i % 2 === 0 || i % 4 < 2)
      ).length;
  if (count !== expected) {
    throw Error("Bitmap benchmark mismatch " + count + " != " + expected);
  }
  return {
    n,
    bytesPerMask: words * 4,
    matches: count,
    medianMs: timings.slice().sort((x, y) => x - y)[3],
    enumerateMs,
    timings,
  };
}
function* bitmapIds(bits) {
  for (let i = 0; i < bits.length; i++) {
    let w = bits[i];
    while (w) {
      const bit = 31 - Math.clz32(w & -w);
      yield i * 32 + bit;
      w = (w & (w - 1)) >>> 0;
    }
  }
}
