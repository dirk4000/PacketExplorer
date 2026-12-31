import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parse, tokenizer } from "acorn";

const productPath = new URL("../../index.html", import.meta.url);
const tokenCache = new Map();

function tokens(code) {
  if (tokenCache.has(code)) return tokenCache.get(code);
  if (code.trimStart().startsWith("<!doctype html>")) {
    const result = [];
    for (const match of code.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
      const [, attributes, body] = match;
      if (
        !/\b(?:id="(?:core|jsDissectorCore|luaPort|luaIR|luaWorker)"|type="module")/.test(
          attributes
        )
      ) {
        continue;
      }
      const offset = match.index + attributes.length + "<script>".length;
      for (const token of tokens(body)) {
        result.push({ ...token, start: token.start + offset, end: token.end + offset });
      }
    }
    tokenCache.set(code, result);
    return result;
  }
  const stream = tokenizer(code, { ecmaVersion: "latest", sourceType: "module" });
  const result = [];
  while (true) {
    const token = stream.getToken();
    if (token.type.label === "eof") break;
    result.push({ type: token.type.label, value: token.value, start: token.start, end: token.end });
  }
  tokenCache.set(code, result);
  return result;
}

function findTokenSequence(code, anchor, from = 0) {
  const sourceTokens = tokens(code);
  const anchorTokens = tokens(anchor);
  for (let i = 0; i <= sourceTokens.length - anchorTokens.length; i++) {
    if (sourceTokens[i].start < from) continue;
    if (
      anchorTokens.every(
        (token, offset) =>
          token.type === sourceTokens[i + offset].type &&
          Object.is(token.value, sourceTokens[i + offset].value)
      )
    )
      return { start: sourceTokens[i].start, end: sourceTokens[i + anchorTokens.length - 1].end };
  }
  return null;
}

export function grabProductText(code, startAnchor, endAnchor) {
  const start = findTokenSequence(code, startAnchor);
  const end = start && findTokenSequence(code, endAnchor, start.end);
  assert(start && end, `Product code range not found: ${startAnchor}`);
  return code.slice(start.start, end.start);
}

export function productLine(code, prefix) {
  const start = findTokenSequence(code, prefix);
  assert(start, `Product statement not found: ${prefix}`);
  const end = code.indexOf("\n", start.start);
  return code.slice(start.start, end < 0 ? code.length : end);
}

function separateTopLevelStatements(code, sourceType) {
  if (!code.trim()) return code;
  const tree = parse(code, { ecmaVersion: "latest", sourceType });
  const edits = [
    ...tree.body.map((statement) => ({ at: statement.start, text: "\n" })),
    ...tree.body
      .filter((statement) => statement.type === "FunctionDeclaration" && statement.generator)
      .map((statement) => ({ at: statement.id.start, text: " " })),
  ].sort((a, b) => a.at - b.at);
  let result = "";
  let offset = 0;
  for (const edit of edits) {
    result += code.slice(offset, edit.at) + edit.text;
    offset = edit.at;
  }
  return result + code.slice(offset);
}

/** Read the generated product and add test-only newlines at parsed statement boundaries. */
export function readProductHtml() {
  const product = readFileSync(productPath, "utf8");
  const scripts = new Map();
  const html = product.replace(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi, (whole, attrs, body) => {
    const id = attrs.match(/\bid="([^"]+)"/i)?.[1];
    if (!id && !/\btype="module"/i.test(attrs)) return whole;
    if (id && !["core", "jsDissectorCore", "luaPort", "luaIR", "luaWorker"].includes(id))
      return whole;
    const sourceType = /\btype="module"/i.test(attrs) ? "module" : "script";
    const separated = separateTopLevelStatements(body, sourceType);
    scripts.set(id || "application", separated);
    return whole.replace(body, () => separated);
  });

  const application = scripts.get("application");
  assert(application !== undefined, "Generated application module is missing");
  const productRuntime =
    ["core", "jsDissectorCore", "luaPort", "luaIR"]
      .map((id) => scripts.get(id) || "")
      .filter(Boolean)
      .join("\n") +
    "\n" +
    application;
  return html.replace(
    /(<script\b[^>]*\btype="module"[^>]*>)[\s\S]*?(<\/script>)/i,
    (_whole, opening, closing) => opening + productRuntime + closing
  );
}
