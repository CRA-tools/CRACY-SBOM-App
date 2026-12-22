// queryText.ts — SQL-like text <-> the AST query object TrendChart sends to
// client.queryData({ queryType: "ast_rows", query: ... }).
//
// This is NOT a general SQL parser. It's a small, hand-rolled reader/writer
// for exactly the shape TrendChart's own fetchRaw/fetchAgg build: one FROM
// table, a flat AND-only WHERE of `field op value` leaves, an optional single
// GROUP BY (either a plain field or the toStartOfInterval(...) bucket
// expression), one ORDER BY column, and LIMIT/OFFSET. Editing a panel's query
// is meant for tweaking those — the time window, the limit, sort order — not
// for arbitrary SQL.
//
// astQueryToSql() always round-trips through sqlToAstQuery() cleanly, so a
// user who opens the box, changes nothing, and hits Save gets back exactly
// the query that was already running.

export interface AstFieldRef {
  op: "field";
  field: string;
  alias?: string;
}

export interface AstFuncCall {
  op: "func";
  name: string;
  args: (AstFieldRef | AstFuncCall | AstLiteral)[];
  alias?: string;
}

export interface AstLiteral {
  op: "literal";
  value: string | number;
}

export type AstSelectItem = AstFieldRef | AstFuncCall;

export interface AstFilterLeaf {
  field: string;
  op: string;
  value: string | number;
}

export interface AstFilterGroup {
  and?: AstFilterNode[];
  or?: AstFilterNode[];
}

export type AstFilterNode = AstFilterLeaf | AstFilterGroup;

export interface AstOrderBy {
  target: { field: string };
  direction: "ASC" | "DESC";
}

export interface AstQuery {
  table: string;
  select?: AstSelectItem[];
  filter?: AstFilterNode;
  group_by?: (AstFieldRef | AstFuncCall)[];
  order_by?: AstOrderBy[];
  limit?: number;
  offset?: number;
}

export type SqlParseResult = { query: AstQuery } | { error: string };

// ---- AST -> SQL text --------------------------------------------------------

function selectItemToSql(item: AstSelectItem): string {
  if (item.op === "field") return item.alias ? `${item.field} AS ${item.alias}` : item.field;
  const args = item.args.map(argToSql).join(", ");
  const base = `${item.name}(${args})`;
  return item.alias ? `${base} AS ${item.alias}` : base;
}

function argToSql(a: AstFieldRef | AstFuncCall | AstLiteral): string {
  if (a.op === "field") return a.field;
  if (a.op === "literal") return typeof a.value === "number" ? String(a.value) : `INTERVAL ${a.value} SECOND`;
  return `${a.name}(${a.args.map(argToSql).join(", ")})`;
}

function valueToSql(v: string | number): string {
  if (typeof v === "number") return String(v);
  return `'${String(v).replace(/'/g, "''")}'`;
}

function filterNodeToSql(n: AstFilterNode, depth = 0): string {
  if ("and" in n && n.and) {
    const parts = n.and.map((c) => filterNodeToSql(c, depth + 1));
    return depth === 0 ? parts.join("\n  AND ") : `(${parts.join(" AND ")})`;
  }
  if ("or" in n && n.or) {
    const parts = n.or.map((c) => filterNodeToSql(c, depth + 1));
    return `(${parts.join(" OR ")})`;
  }
  const leaf = n as AstFilterLeaf;
  return `${leaf.field} ${leaf.op} ${valueToSql(leaf.value)}`;
}

function groupByItemToSql(g: AstFieldRef | AstFuncCall): string {
  return g.op === "field" ? g.field : `${g.name}(${g.args.map(argToSql).join(", ")})`;
}

export function astQueryToSql(q: AstQuery): string {
  const lines: string[] = [];
  const selectSql = q.select && q.select.length ? q.select.map(selectItemToSql).join(",\n  ") : "*";
  lines.push(`SELECT ${selectSql}`);
  lines.push(`FROM ${q.table}`);
  if (q.filter) lines.push(`WHERE ${filterNodeToSql(q.filter)}`);
  if (q.group_by && q.group_by.length) lines.push(`GROUP BY ${q.group_by.map(groupByItemToSql).join(", ")}`);
  if (q.order_by && q.order_by.length) {
    lines.push(`ORDER BY ${q.order_by.map((o) => `${o.target.field} ${o.direction}`).join(", ")}`);
  }
  if (q.limit != null) lines.push(`LIMIT ${q.limit}${q.offset ? ` OFFSET ${q.offset}` : ""}`);
  return lines.join("\n");
}

// ---- SQL text -> AST --------------------------------------------------------

/** Split on a top-level separator (case-insensitive keyword), respecting
 *  parens and quotes so `avg(x)` or `'a AND b'` never get cut in half. */
function splitTopLevel(text: string, sep: RegExp): string[] {
  const parts: string[] = [];
  let depth = 0;
  let quote: string | null = null;
  let start = 0;
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (quote) {
      if (ch === quote) quote = null;
      i++;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      i++;
      continue;
    }
    if (ch === "(") { depth++; i++; continue; }
    if (ch === ")") { depth--; i++; continue; }
    if (depth === 0) {
      sep.lastIndex = i;
      const m = sep.exec(text);
      if (m && m.index === i) {
        parts.push(text.slice(start, i));
        i += m[0].length;
        start = i;
        continue;
      }
    }
    i++;
  }
  parts.push(text.slice(start));
  return parts.map((p) => p.trim()).filter((p) => p.length > 0);
}

function parseValue(raw: string): string | number {
  const t = raw.trim();
  if ((t.startsWith("'") && t.endsWith("'")) || (t.startsWith('"') && t.endsWith('"'))) {
    return t.slice(1, -1).replace(/''/g, "'");
  }
  const n = Number(t);
  if (!Number.isNaN(n) && t !== "") return n;
  return t;
}

const FILTER_OPS = [">=", "<=", "!=", "=", ">", "<"];

/** Parses `field op value` procedurally rather than with one regex: a regex
 *  here can backtrack a two-char operator like ">=" down to ">" plus a
 *  bogus one-char "=" value when the real value is missing, silently
 *  accepting garbage instead of erroring. Finding the operator by explicit
 *  prefix match, then requiring a genuinely non-empty value after it, closes
 *  that hole. */
function parseFilterLeaf(text: string): AstFilterLeaf | { error: string } {
  const t = text.trim();
  const fieldMatch = /^(\S+)\s*/.exec(t);
  if (!fieldMatch) return { error: `Could not parse condition: "${text}" (expected "field op value")` };
  const field = fieldMatch[1];
  const rest = t.slice(fieldMatch[0].length);
  const op = FILTER_OPS.find((o) => rest.startsWith(o));
  if (!op) return { error: `Could not parse condition: "${text}" (expected an operator: ${FILTER_OPS.join(", ")})` };
  const valueText = rest.slice(op.length).trim();
  if (!valueText) return { error: `Missing value for condition "${field} ${op} ..." — a value is required after the operator.` };
  return { field, op, value: parseValue(valueText) };
}

function parseFilter(text: string): AstFilterNode | { error: string } {
  const ors = splitTopLevel(text, /\bOR\b/gi);
  if (ors.length > 1) {
    const nodes: AstFilterNode[] = [];
    for (const o of ors) {
      const inner = o.trim().replace(/^\(|\)$/g, "");
      const n = parseFilter(inner);
      if ("error" in n) return n;
      nodes.push(n);
    }
    return { or: nodes };
  }
  const ands = splitTopLevel(text, /\bAND\b/gi);
  const leaves: AstFilterNode[] = [];
  for (const a of ands) {
    const inner = a.trim().replace(/^\(|\)$/g, "");
    if (/\bOR\b/i.test(inner) && inner.includes("(")) {
      const n = parseFilter(inner);
      if ("error" in n) return n;
      leaves.push(n);
      continue;
    }
    const leaf = parseFilterLeaf(inner);
    if ("error" in leaf) return leaf;
    leaves.push(leaf);
  }
  return leaves.length === 1 ? leaves[0] : { and: leaves };
}

const BUCKET_RE =
  /^toStartOfInterval\(\s*([A-Za-z0-9_.]+)\s*,\s*(?:toIntervalSecond\(\s*(\d+)\s*\)|INTERVAL\s+(\d+)\s+SECOND)\s*\)(?:\s+AS\s+(\w+))?$/i;

/** Recognizes the one func expression this codebase ever builds: the
 *  toStartOfInterval bucket. Used by both SELECT items (aliased "bucket")
 *  and GROUP BY (unaliased) — kept as one parser so both stay in sync. */
function parseBucketExpr(t: string): AstFuncCall | null {
  const bucket = BUCKET_RE.exec(t);
  if (!bucket) return null;
  const field = bucket[1];
  const seconds = Number(bucket[2] ?? bucket[3]);
  return {
    op: "func",
    name: "toStartOfInterval",
    args: [
      { op: "field", field },
      { op: "func", name: "toIntervalSecond", args: [{ op: "literal", value: seconds }] },
    ],
    alias: bucket[4],
  };
}

function parseGroupByItem(text: string): AstFieldRef | AstFuncCall | { error: string } {
  const t = text.trim();
  const bucket = parseBucketExpr(t);
  if (bucket) return { ...bucket, alias: undefined };
  if (/^[A-Za-z0-9_.]+$/.test(t)) return { op: "field", field: t };
  return { error: `Unsupported GROUP BY expression: "${t}" (only a plain field or toStartOfInterval(field, INTERVAL n SECOND) is supported)` };
}

const AGG_FN_RE = /^(avg|min|max|sum|count)\(\s*([A-Za-z0-9_.]+)\s*\)(?:\s+AS\s+(\w+))?$/i;
const FIELD_RE = /^([A-Za-z0-9_.]+)(?:\s+AS\s+(\w+))?$/i;

function parseSelectItem(text: string): AstSelectItem | { error: string } {
  const t = text.trim();
  const bucket = parseBucketExpr(t);
  if (bucket) return bucket.alias ? bucket : { ...bucket, alias: "bucket" };
  const agg = AGG_FN_RE.exec(t);
  if (agg) {
    return { op: "func", name: agg[1].toLowerCase(), args: [{ op: "field", field: agg[2] }], alias: agg[3] };
  }
  const field = FIELD_RE.exec(t);
  if (field) return { op: "field", field: field[1], alias: field[2] };
  return { error: `Could not parse SELECT item: "${t}"` };
}

/** Rewrites just the `tf >= ...` / `tf < ...` (or `>`/`<=`) leaves of a
 *  filter tree to fresh ISO bounds, leaving every other leaf, AND/OR
 *  structure, and field untouched. If no leaf on `tf` exists anywhere in the
 *  tree, the live window is AND-ed in fresh rather than silently dropped. */
function injectTimeWindow(
  node: AstFilterNode | undefined,
  tf: string,
  fromMs: number,
  toMs: number,
): { filter: AstFilterNode; replaced: boolean } {
  if (!node) {
    return {
      filter: {
        and: [
          { field: tf, op: ">=", value: new Date(fromMs).toISOString() },
          { field: tf, op: "<", value: new Date(toMs).toISOString() },
        ],
      },
      replaced: true,
    };
  }
  if ("and" in node && node.and) {
    let replaced = false;
    const and = node.and.map((c) => {
      const r = injectTimeWindow(c, tf, fromMs, toMs);
      replaced = replaced || r.replaced;
      return r.filter;
    });
    return { filter: { and }, replaced };
  }
  if ("or" in node && node.or) {
    let replaced = false;
    const or = node.or.map((c) => {
      const r = injectTimeWindow(c, tf, fromMs, toMs);
      replaced = replaced || r.replaced;
      return r.filter;
    });
    return { filter: { or }, replaced };
  }
  const leaf = node as AstFilterLeaf;
  if (leaf.field === tf && (leaf.op === ">=" || leaf.op === ">")) {
    return { filter: { ...leaf, value: new Date(fromMs).toISOString() }, replaced: true };
  }
  if (leaf.field === tf && (leaf.op === "<" || leaf.op === "<=")) {
    return { filter: { ...leaf, value: new Date(toMs).toISOString() }, replaced: true };
  }
  return { filter: leaf, replaced: false };
}

/** Returns `query` with its `tf` time-window bounds replaced by the live
 *  `fromMs`/`toMs`, so a saved query override keeps following the chart's
 *  current time range instead of freezing at whatever was live when it was
 *  saved. All other WHERE conditions, SELECT columns, GROUP BY, ORDER BY,
 *  and LIMIT are passed through unchanged. */
export function withLiveTimeWindow(query: AstQuery, tf: string, fromMs: number, toMs: number): AstQuery {
  const { filter, replaced } = injectTimeWindow(query.filter, tf, fromMs, toMs);
  if (replaced) return { ...query, filter };
  const win: AstFilterNode = {
    and: [
      { field: tf, op: ">=", value: new Date(fromMs).toISOString() },
      { field: tf, op: "<", value: new Date(toMs).toISOString() },
    ],
  };
  return { ...query, filter: query.filter ? { and: [win, query.filter] } : win };
}

/** Tag keys implied by a query's select list, or null if anything past the
 *  time dimension (always skipped — the first item) isn't a plain field
 *  reference. Used wherever a raw query override's own SELECT should decide
 *  which tags get parsed/plotted, rather than trusting a caller-supplied
 *  key list that may be stale relative to what the query actually asks
 *  for. */
export function simpleSelectFields(q: AstQuery): string[] | null {
  const items = q.select ?? [];
  const rest = items.slice(1);
  const keys: string[] = [];
  for (const item of rest) {
    if (item.op !== "field") return null;
    keys.push(item.field);
  }
  return keys;
}

export function sqlToAstQuery(sqlText: string): SqlParseResult {
  const text = sqlText.trim();
  if (!text) return { error: "Query is empty." };

  const selectMatch = /^SELECT\s+([\s\S]+?)\s+FROM\s+(\S+)([\s\S]*)$/i.exec(text);
  if (!selectMatch) return { error: 'Expected "SELECT ... FROM <table>" at the start of the query.' };

  const [, selectText, table, rest] = selectMatch;

  let select: AstSelectItem[] | undefined;
  if (selectText.trim() !== "*") {
    select = [];
    for (const part of splitTopLevel(selectText, /,/g)) {
      const item = parseSelectItem(part);
      if ("error" in item) return item;
      select.push(item);
    }
  }

  const whereMatch = /\bWHERE\s+([\s\S]+?)(?=\bGROUP BY\b|\bORDER BY\b|\bLIMIT\b|$)/i.exec(rest);
  const groupByMatch = /\bGROUP BY\s+([\s\S]+?)(?=\bORDER BY\b|\bLIMIT\b|$)/i.exec(rest);
  const orderByMatch = /\bORDER BY\s+([\s\S]+?)(?=\bLIMIT\b|$)/i.exec(rest);
  const limitMatch = /\bLIMIT\s+(\d+)(?:\s+OFFSET\s+(\d+))?\s*$/i.exec(rest.trim());
  if (/\bLIMIT\b/i.test(rest) && !limitMatch) {
    return { error: 'Could not parse LIMIT clause (expected "LIMIT <number>", optionally followed by "OFFSET <number>").' };
  }

  let filter: AstFilterNode | undefined;
  if (whereMatch) {
    const f = parseFilter(whereMatch[1]);
    if ("error" in f) return f;
    filter = f;
  }

  let group_by: (AstFieldRef | AstFuncCall)[] | undefined;
  if (groupByMatch) {
    group_by = [];
    for (const part of splitTopLevel(groupByMatch[1], /,/g)) {
      const g = parseGroupByItem(part);
      if ("error" in g) return g;
      group_by.push(g);
    }
  }

  let order_by: AstOrderBy[] | undefined;
  if (orderByMatch) {
    order_by = [];
    for (const part of splitTopLevel(orderByMatch[1], /,/g)) {
      const m = /^([A-Za-z0-9_.]+)(?:\s+(ASC|DESC))?$/i.exec(part.trim());
      if (!m) return { error: `Could not parse ORDER BY item: "${part}"` };
      order_by.push({ target: { field: m[1] }, direction: (m[2]?.toUpperCase() as "ASC" | "DESC") || "DESC" });
    }
  }

  let limit: number | undefined;
  let offset: number | undefined;
  if (limitMatch) {
    limit = Number(limitMatch[1]);
    if (limitMatch[2]) offset = Number(limitMatch[2]);
  }

  return { query: { table: table.trim(), select, filter, group_by, order_by, limit, offset } };
}
