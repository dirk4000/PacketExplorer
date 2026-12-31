// Session-local, opt-in leveled log. Keep first 500 entries, never enlarge the packet index.
const PS_LOG_LEVELS = Object.freeze({
  trace: 0,
  debug: 1,
  info: 2,
  warn: 3,
  error: 4,
});
function psPluginPrintLog(changed = () => {}, limit = 500) {
  const log = {
    enabled: false,
    minLevel: "trace",
    lines: [],
    dropped: 0,
    clear() {
      this.lines.length = 0;
      this.dropped = 0;
      changed();
    },
    accepts(level = "info") {
      return (
        this.enabled &&
        Object.hasOwn(PS_LOG_LEVELS, level) &&
        PS_LOG_LEVELS[level] >= PS_LOG_LEVELS[this.minLevel]
      );
    },
    append(context, args) {
      const level = context.level || "info";
      if (!this.accepts(level)) {
        return;
      }
      if (this.lines.length >= limit) {
        this.dropped++;
        changed();
        return;
      }
      let text = "";
      for (let i = 0; i < Math.min(args.length, 100) && text.length < 2048; i++) {
        const v = args[i];
        const t =
          v == null
            ? "nil"
            : ["string", "number", "boolean", "bigint"].includes(typeof v)
              ? String(v)
              : "[object]";
        text += (i ? "\t" : "") + t.slice(0, 2048 - text.length);
      }
      this.lines.push({ ...context, level, text: text.slice(0, 2048) });
      changed();
    },
    addDropped(n) {
      if (this.enabled && n > 0) {
        this.dropped += n;
        changed();
      }
    },
    text(query = "") {
      const q = String(query).toLowerCase();
      return (
        this.lines
          .filter(
            (x) =>
              !q ||
              [x.level, x.engine, x.file, x.protocol, x.frame, x.stage, x.text]
                .join(" ")
                .toLowerCase()
                .includes(q)
          )
          .map(
            (x) =>
              "[" +
              [
                x.level?.toUpperCase(),
                x.engine,
                x.file,
                x.protocol,
                x.frame != null ? "frame " + x.frame : null,
                x.stage,
              ]
                .filter(Boolean)
                .join(" · ") +
              "] " +
              x.text
          )
          .join("\n") +
        (this.dropped
          ? "\n… " + this.dropped + " additional print calls omitted (clear log to record again)."
          : "")
      );
    },
  };
  return log;
}

("use strict");
