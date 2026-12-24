// The app's three threat-intel feeds (EPSS, CISA KEV, ENISA EUVD) as the pages read them: the
// pass that asks a feed about the findings' CVEs, the minute's retry while a feed does not answer,
// and what a feed's newest row says (ThreatIntelFeed.md; REQ-002 R-108, R-114; platform
// REQ-005 D318 (7), (10); T2124). App code, not platform runtime: the scaffolder does not refresh
// this file. Unit test: scripts/unit/feedStatus.test.mjs.

/** The words for why a feed read failed: the error's message as it came, else "no answer". */
export function feedReason(e: unknown): string {
  const m = (e as any)?.message ?? e;
  return m == null || m === "" ? "no answer" : String(m);
}

export type FeedPass = { failed: boolean; cancelled: boolean };

/**
 * One pass over the CVEs a feed has not been asked about, in chunks. A chunk's CVEs are marked
 * asked only once the feed answered: at the first refused or timed-out chunk (the reference edge
 * stopped, D318 (7)) the pass stops, reports the reason and leaves the rest unasked, so they are
 * asked again and none reads "not in KEV" or "no EPSS score". `cancelled` says the pass was
 * interrupted (newer scan data, or the page went away): the caller runs it again. An answered chunk is
 * taken even then: it counts as asked, so no later pass brings its rows.
 */
export async function runFeedPass(o: {
  want: string[];
  query: (ids: string[]) => Promise<any[]>;
  asked: Set<string>;
  cancelled: () => boolean;
  take: (rows: any[], ids: Set<string>) => void;
  answered: () => void;
  failed: (reason: string) => void;
  chunk?: number;
}): Promise<FeedPass> {
  const size = o.chunk ?? 200;
  for (let i = 0; i < o.want.length; i += size) {
    if (o.cancelled()) return { failed: false, cancelled: true };
    const ids = o.want.slice(i, i + size);
    let rows: any[];
    try {
      rows = await o.query(ids);
    } catch (e) {
      o.failed(feedReason(e));
      return { failed: true, cancelled: o.cancelled() };
    }
    o.answered();
    for (const id of ids) o.asked.add(id);
    o.take(rows ?? [], new Set(ids));
  }
  return { failed: false, cancelled: o.cancelled() };
}

export type FeedRetry = { schedule: () => void; clear: () => void; pending: () => boolean };

/**
 * The minute's retry of the feeds that did not answer: one timer at a time; `clear` (the page
 * unmounting) stops it, and nothing scheduled after that starts a timer, so a read that fails
 * after the page went away leaves none behind.
 */
export function feedRetry(
  fire: () => void,
  ms = 60_000,
  timers: { set: (f: () => void, ms: number) => any; clear: (t: any) => void } = { set: (f, n) => setTimeout(f, n), clear: (t) => clearTimeout(t) },
): FeedRetry {
  let t: any = null;
  let done = false;
  return {
    schedule() {
      if (done || t != null) return;
      t = timers.set(() => { t = null; if (!done) fire(); }, ms);
    },
    clear() {
      done = true;
      if (t != null) { timers.clear(t); t = null; }
    },
    pending: () => t != null,
  };
}

/** A row's platform write time (`_system_ts`) in ms, and nothing else (never a feed column). */
export function systemTsMs(row: any): number | null {
  if (!row) return null;
  const v: any = row._system_ts;
  if (v == null || v === "") return null;
  if (typeof v === "number") return v < 1e12 ? v * 1000 : v;
  const s = String(v).trim();
  if (/^\d+$/.test(s)) { const n = Number(s); return n < 1e12 ? n * 1000 : n; }
  const d = new Date(s.replace(" ", "T"));
  return isNaN(d.getTime()) ? null : d.getTime();
}

/**
 * What a feed's newest row says: its write time; rows without one (read through the reference
 * organisation, D318 (10): results only); no rows (a new install before its first fetch); or no
 * answer (unavailable, D318 (7): the band above every page says it).
 */
export type NewestRow =
  | { kind: "time"; ms: number }
  | { kind: "results" }
  | { kind: "empty" }
  | { kind: "unavailable"; reason: string };

export async function newestRowState(read: () => Promise<any>): Promise<NewestRow> {
  let res: any;
  try { res = await read(); } catch (e) { return { kind: "unavailable", reason: feedReason(e) }; }
  const row = (res?.rows || [])[0];
  if (!row) return { kind: "empty" };
  const ms = systemTsMs(row);
  return ms == null ? { kind: "results" } : { kind: "time", ms };
}

/** The to-do list's line while CISA KEV or EPSS holds no rows, in place of its all-clear. */
export function emptyFeedsLine(names: string[]): string {
  if (names.length === 0) return "";
  return `${listOf(names)} ${names.length === 1 ? "has" : "have"} no rows yet, so nothing is ranked by ${names.length === 1 ? "it" : "them"}.`;
}

/** "A", "A and B", "A, B and C". */
function listOf(names: string[]): string {
  return names.length === 1 ? names[0] : names.slice(0, -1).join(", ") + " and " + names[names.length - 1];
}

/**
 * The to-do list's line in place of its all-clear (REQ-002 R-108; T2124, T2161; platform REQ-005
 * D318 (7)): "" when nothing holds it. Each feed is named once, under the first reason that applies,
 * one sentence per reason in this order, joined by a space: unavailable (the band's `feedDown`, or
 * the page's newest-row read refused — CISA KEV, EPSS and ENISA EUVD), still being checked (not yet
 * asked about every finding's CVE — CISA KEV and EPSS), no rows (CISA KEV and EPSS). The caller
 * decides which feeds each list may hold; an empty, unavailable or unchecked feed never reads as
 * "nothing exploited".
 */
export function allClearHold(o: { unavailable: string[]; unchecked: string[]; empty: string[] }): string {
  const seen = new Set<string>();
  const take = (xs: string[]) => xs.filter((x) => !seen.has(x) && (seen.add(x), true));
  const down = take(o.unavailable), checking = take(o.unchecked), empty = take(o.empty);
  const out: string[] = [];
  if (down.length) {
    const one = down.length === 1;
    out.push(`${listOf(down)} ${one ? "is" : "are"} unavailable, so nothing is ranked by ${one ? "it until it answers" : "them until they answer"}.`);
  }
  if (checking.length) {
    const one = checking.length === 1;
    out.push(`${listOf(checking)} ${one ? "is" : "are"} still being checked, so nothing is ranked by ${one ? "it" : "them"} yet.`);
  }
  if (empty.length) out.push(emptyFeedsLine(empty));
  return out.join(" ");
}

/**
 * A feed read for the hand-added findings' CVEs (T2178, REQ-002 R-108): its rows, or the feed
 * unavailable with the reason. A refused or timed-out read is never an empty answer.
 */
export async function manualFeedRead(read: () => Promise<any>): Promise<{ rows: any[] } | { down: string }> {
  try {
    const r = await read();
    return { rows: (r?.rows || []) as any[] };
  } catch (e) {
    return { down: feedReason(e) };
  }
}

/** Where a feed stands for the hand-added findings: not read yet or refused, answered, or none to ask about. */
export type ManualFeed = "pending" | "asked" | "none";

/**
 * Whether a feed is checked for every finding's CVE, the hand-added ones too (T2178, REQ-002 R-108):
 * the seed ended (`seeded`, set only where it ends, never by the subscription; a failed seed leaves
 * it false), the scan pass asked about every scanned CVE (`scanned`, when there is a scanned finding
 * at all), and the hand-added findings' read answered or found none.
 */
export function feedChecked(o: { scanned: boolean; scannedAny: boolean; seeded: boolean; manual: ManualFeed }): boolean {
  return o.seeded && (!o.scannedAny || o.scanned) && o.manual !== "pending";
}

/**
 * The hand-added findings' feed reads as the app component keeps them (T2178, REQ-002 R-108): each
 * feed "asked" once its read answered, else "pending" with the reason it is unavailable.
 */
export function manualFeedState<K extends string>(keys: readonly K[], got: ({ rows: any[] } | { down: string })[]): { feed: Record<K, ManualFeed>; down: Record<string, string> } {
  const feed = {} as Record<K, ManualFeed>, down: Record<string, string> = {};
  keys.forEach((k, i) => {
    const g = got[i];
    if ("down" in g) { feed[k] = "pending"; down[k] = g.down; } else feed[k] = "asked";
  });
  return { feed, down };
}

/**
 * The Dashboard's loading marks (REQ-002 R-108, T2178, T2189): CISA KEV and ENISA EUVD each show
 * "…" while unchecked with none of their rows arrived; `exploited` while either is unchecked, whatever rows
 * arrived (a pass part-way, or one that failed after some rows, R-108) — the *Exploited (KEV)*
 * tile, the Coverage header's "{n} actively exploited" and its "✓ none known-exploited", never a CISA-only
 * count or all-clear (product owner, answer A, 2026-12-19, over the whole Dashboard); also while either
 * holds no rows (`kevEmpty`/`enisaEmpty`). `epss` (R-115) while no EPSS row arrived and either it
 * is unchecked or `epssWait`: a finding has a CVE, and EPSS is unavailable or not known to hold rows. With
 * nothing to score it is checked, so it never waits.
 */
export function dashboardFeedLoading(o: { kevChecked: boolean; kevRows: number; enisaChecked: boolean; enisaRows: number; kevEmpty?: boolean; enisaEmpty?: boolean; epssChecked?: boolean; epssRows?: number; epssWait?: boolean }): { kev: boolean; enisa: boolean; epss: boolean; exploited: boolean } {
  const kev = !o.kevChecked && o.kevRows === 0, enisa = !o.enisaChecked && o.enisaRows === 0;
  // An empty CISA KEV or ENISA EUVD (no rows yet) is no all-clear either (T2223).
  return { kev, enisa, epss: !o.epssRows && (!o.epssChecked || !!o.epssWait), exploited: !o.kevChecked || !o.enisaChecked || !!o.kevEmpty || !!o.enisaEmpty };
}

/**
 * Why an exploited count or "none known-exploited" outside the Dashboard waits (REQ-002 R-108,
 * answer A's reach; T2212): the top bar badge, the Sources cards and a source's page. "" once CISA
 * KEV and ENISA EUVD are both checked and neither is unavailable (`feedDown`) nor empty (no rows yet,
 * T2223); else the feeds it waits for, unavailable first, then still being checked, then no rows, each
 * feed under its first reason, one clause per reason joined by "; ".
 */
export function exploitedWait(o: { kevChecked: boolean; enisaChecked: boolean; kevDown: boolean; enisaDown: boolean; kevEmpty?: boolean; enisaEmpty?: boolean }): string {
  const feeds = [["CISA KEV", o.kevChecked, o.kevDown, !!o.kevEmpty], ["ENISA EUVD", o.enisaChecked, o.enisaDown, !!o.enisaEmpty]] as const;
  const down = feeds.filter((f) => f[2]).map((f) => f[0]);
  const checking = feeds.filter((f) => !f[2] && !f[1]).map((f) => f[0]);
  const empty = feeds.filter((f) => !f[2] && f[1] && f[3]).map((f) => f[0]);
  const out: string[] = [];
  if (down.length) out.push(`${listOf(down)} ${down.length === 1 ? "is" : "are"} unavailable`);
  if (checking.length) out.push(`${listOf(checking)} ${checking.length === 1 ? "is" : "are"} still being checked`);
  if (empty.length) out.push(`${listOf(empty)} ${empty.length === 1 ? "has" : "have"} no rows yet`);
  return out.join("; ");
}

/**
 * One Remediation worklist row's *KEV* column and priority (REQ-002 R-108, T2224, the product owner's
 * answer B, 2026-12-19). `wait` is `exploitedWait`'s words. A row whose CVE CISA KEV or ENISA EUVD
 * already lists reads KEV and P1, wait or not (a known-exploited CVE is a fact, not a CISA-only count).
 * While waiting, a row with a CVE that neither lists reads "…" in its *KEV* column and "…" for its
 * priority unless it is critical (P1 whatever the feeds say). AI model and Ansible findings (`analyser`)
 * are on neither list: "—" and their severity priority throughout; so is a row with no CVE to check
 * (`cve` false: a GHSA id with no CVE behind it), there being nothing to wait for.
 */
export type WorklistMark = { kev: "KEV" | "—" | "…"; prio: "P1" | "P2" | "P3" | "…" };
export function worklistRow(o: { analyser: boolean; cve: boolean; severity: string; listed: boolean; wait: string }): WorklistMark {
  const sev = String(o.severity || "").toLowerCase();
  const bySev = sev === "critical" ? "P1" : sev === "high" ? "P2" : "P3";
  if (o.analyser) return { kev: "—", prio: bySev };
  if (o.listed) return { kev: "KEV", prio: "P1" };
  if (o.wait && o.cve) return { kev: "…", prio: sev === "critical" ? "P1" : "…" };
  return { kev: "—", prio: bySev };
}

/**
 * The Remediation worklist's order (REQ-002 R-108, T2224, answer B): exploited (KEV) first, then
 * severity (`sev`, its index in the severity order, negative for none), then EPSS, highest first. While
 * `wait` (`exploitedWait`'s words) is set the order has no exploited term, so a listed row stays in its
 * severity group and nothing moves as one exploited feed answers and then the other; the list is
 * ranked once more, exploited first, when the wait ends. An AI model or Ansible finding (`analyser`) is
 * never exploited and has no EPSS score. Returns a sorted copy; equal rows keep their order.
 */
export function worklistOrder<T>(rows: readonly T[], key: (r: T) => { analyser: boolean; listed: boolean; sev: number; epss: number }, wait: string): T[] {
  const ks = new Map<T, { x: number; s: number; e: number }>();
  for (const r of rows) {
    const k = key(r);
    ks.set(r, { x: !wait && !k.analyser && k.listed ? 0 : 1, s: k.sev < 0 ? 99 : k.sev, e: k.analyser ? 0 : k.epss || 0 });
  }
  return rows.slice().sort((a, b) => {
    const ka = ks.get(a)!, kb = ks.get(b)!;
    return ka.x - kb.x || ka.s - kb.s || kb.e - ka.e;
  });
}

/**
 * The CVE ids behind a finding (REQ-002 R-103): every CVE in its `cve_urls`, and its own id when that is
 * a CVE. Scanners report a finding under a CVE or a GHSA id; the feeds are keyed by CVE only, so a GHSA
 * row is read through the CVEs its NVD links name. Accepts scanned rows (`vulnerability_id`) and grype
 * rows (`cve_id`).
 */
const CVE_RE_SHARED = /CVE-\d{4}-\d+/gi;
export function cvesFrom(v: any): string[] {
  const out = new Set<string>();
  const s = String(v?.cve_urls ?? "");
  let m: RegExpExecArray | null;
  CVE_RE_SHARED.lastIndex = 0;
  while ((m = CVE_RE_SHARED.exec(s))) out.add(m[0].toUpperCase());
  const vid = String(v?.vulnerability_id ?? v?.cve_id ?? v?.cve ?? "").trim().toUpperCase();
  if (/^CVE-\d{4}-\d+$/.test(vid)) out.add(vid);
  return [...out];
}

/** The distinct CVEs the hand-added findings' feed read asks about (T2301): `cvesFrom` of each. */
export function manualCves(rows: readonly any[]): string[] {
  const out = new Set<string>();
  for (const r of rows) for (const c of cvesFrom(r)) out.add(c);
  return [...out];
}

/**
 * A Remediation row read through its CVEs (REQ-002 R-108, T2301): `listed` when CISA KEV or ENISA EUVD
 * lists any of them, `epss` the highest of their scores, or null when none has one.
 */
export function worklistLookup(cves: readonly string[], kev: Record<string, any>, enisa: Record<string, any>, epss: Record<string, any>): { listed: boolean; epss: number | null } {
  let listed = false;
  let best: number | null = null;
  for (const c of cves) {
    if (kev[c] || enisa[c]) listed = true;
    const e = epss[c];
    const raw = e?.epss_score ?? e?.epss;
    const n = raw != null && raw !== "" ? parseFloat(String(raw)) : NaN;
    if (!Number.isNaN(n) && (best == null || n > best)) best = n;
  }
  return { listed, epss: best };
}

/**
 * The Remediation tiles (REQ-002 R-108, T2214, T2301): Open (Open or In progress), KEV-exploited,
 * Fix available and Accepted risk. KEV-exploited is null ("…") while `wait` is set and a row in scope
 * has a CVE (`hasCve`, the test the ranking-wait line uses), so a source of GHSA rows with no CVE
 * behind them reads its count, not "…".
 */
export function remediationCounts(rows: readonly { status: string; analyser: boolean; hasCve: boolean; listed: boolean; fixed: boolean }[], wait: string): { open: number; kev: number | null; fix: number; acc: number } {
  let open = 0, kev = 0, fix = 0, acc = 0, cves = 0;
  for (const r of rows) {
    if (r.status === "Open" || r.status === "In progress") open++;
    if (!r.analyser) {
      if (r.hasCve) cves++;
      if (r.listed) kev++;
    }
    if (r.fixed) fix++;
    if (r.status === "Accepted risk") acc++;
  }
  return { open, kev: wait && cves > 0 ? null : kev, fix, acc };
}

/**
 * The distinct CVEs behind the rows, and those CISA KEV or ENISA EUVD lists (REQ-002 R-107, T2302): every
 * exploited count reads a finding through `cvesFrom`, so a GHSA row counts as the CVE behind it, a row
 * under two CVEs counts both, and a CVE in two rows counts once.
 */
export function exploitedCves(rows: readonly any[], kev: Record<string, any>, enisa: Record<string, any>): { cves: Set<string>; listed: Set<string> } {
  const cves = new Set<string>();
  const listed = new Set<string>();
  for (const r of rows) for (const c of cvesFrom(r)) {
    cves.add(c);
    if (kev[c] || enisa[c]) listed.add(c);
  }
  return { cves, listed };
}

/** The feed row of the first of a row's CVEs the feed lists, or undefined (a row's KEV and ENISA marks; T2302). */
export function listedRow<R>(cves: readonly string[], lookup: Record<string, R>): R | undefined {
  for (const c of cves) if (lookup[c]) return lookup[c];
  return undefined;
}

/** The EPSS row of the highest-scored of a row's CVEs, or undefined when none has a score (as `worklistLookup`; T2302). */
export function topEpssRow<R>(cves: readonly string[], epss: Record<string, R>): R | undefined {
  let best: R | undefined;
  let bestN = -Infinity;
  for (const c of cves) {
    const e: any = epss[c];
    const raw = e?.epss_score ?? e?.epss;
    const n = raw != null && raw !== "" ? parseFloat(String(raw)) : NaN;
    if (!Number.isNaN(n) && n > bestN) { best = e; bestN = n; }
  }
  return best;
}

/**
 * The rows under each CVE behind them (the Threat Intel aggregation, one entry per CVE; T2302): a row under
 * two CVEs is under both, a row with none under neither. Keys keep the order the CVEs are first met.
 */
export function rowsByCve<T>(rows: readonly T[]): Map<string, T[]> {
  const out = new Map<string, T[]>();
  for (const r of rows) for (const c of cvesFrom(r)) {
    const xs = out.get(c);
    if (xs) xs.push(r); else out.set(c, [r]);
  }
  return out;
}

/** The source page's CSV columns (REQ-002 R-108, T2302): `cves` last, so a reader by position is unaffected. */
export const SOURCE_CSV_HEADER: readonly string[] = ["cve_id", "ghsa_id", "severity", "score", "epss_score", "percentile", "cisa_kev", "cisa_vendor", "cisa_product", "cisa_date_added", "enisa_kev", "enisa_euvd", "enisa_base_score", "enisa_exploited_since", "package", "fixed_version", "description", "source_url", "ci_context", "cves"];

/**
 * One line of the source page's CSV (REQ-002 R-108, T2302): what the screen shows for the row, read through
 * the CVEs behind it (the KEV and ENISA columns from the first of them each feed lists, `listedRow`; EPSS
 * from the highest-scored, `topEpssRow`) and every one of those CVEs in `cves`. `pkg` and `ci` are the
 * package label and CI context words the page writes.
 */
export function sourceCsvLine(v: any, look: { kev: Record<string, any>; enisa: Record<string, any>; epss: Record<string, any> }, pkg: string, ci: string): string {
  const esc = (s: any) => '"' + String(s ?? "").replace(/"/g, '""') + '"';
  const cs = cvesFrom(v);
  const k7 = listedRow(cs, look.kev), en = listedRow(cs, look.enisa), ep = topEpssRow(cs, look.epss);
  return [esc(v.cve || ""), esc(v.vulnerability_id || ""), esc(v.severity || ""), esc(v.score || ""), esc(ep?.epss_score || en?.epss || ""), esc(ep?.percentile || ""), k7 ? "yes" : "no", esc(k7?.vendor || ""), esc(k7?.product || ""), esc(k7?.date_added || ""), en ? "yes" : "no", esc(en?.euvd_id || ""), esc(en?.base_score || ""), esc(en?.exploited_since || ""), esc(pkg), esc(v.fixed_version || ""), esc(v.description || ""), esc(v.source_url || ""), esc(ci), esc(cs.join(" "))].join(",");
}

/** The Vulnerabilities page's CSV columns (REQ-002 R-108, T2302; moved from `VulnsPage`'s `exportCsv`, T2311): `cves` last. */
export const VULNS_CSV_HEADER: readonly string[] = ["cve", "severity", "cvss", "epss", "cisa_kev", "enisa", "repo", "package", "version", "path", "fix", "ci_context", "cves"];

/**
 * One line of the Vulnerabilities page's CSV (REQ-002 R-108, T2311; the cells `exportCsv` wrote, T2302): an entry
 * `a` (its id as given, severity, CVSS, EPSS, its CISA KEV and ENISA marks read through the CVEs behind its rows,
 * and those CVEs) and one of its occurrences `o` (source, package, version, path, fix). `ci` is the CI context
 * words the page writes for `o`.
 */
export function vulnsCsvLine(
  a: { id: string; sev: string; score?: any; epss?: any; cisa: boolean; enisa: boolean; cves: readonly string[] },
  o: { repoLabel?: string; pkg?: string; version?: string; path?: string; fix?: string },
  ci: string,
): string {
  const esc = (s: any) => '"' + String(s == null ? "" : s).replace(/"/g, '""') + '"';
  return [esc(a.id), esc(a.sev), a.score || "", a.epss || "", a.cisa ? "yes" : "no", a.enisa ? "yes" : "no", esc(o.repoLabel), esc(o.pkg), esc(o.version), esc(o.path), esc(o.fix), esc(ci), esc(a.cves.join(" "))].join(",");
}

/** Threat Intel's empty box with package findings in scope but no CVE behind any (REQ-002 R-108, T2311). */
export const TI_NO_CVES = "No CVEs behind the findings in scope: each is an advisory id (GHSA or other) that names no CVE, so no feed can match it. They are listed on Vulnerabilities and Remediation.";
/** Threat Intel's empty box with no findings in scope (as before T2311). */
export const TI_NO_FINDINGS = "No CVEs in scope yet. Add a repository from Add Repo, then Run Scan on Sources.";

/**
 * Which words Threat Intel's empty box shows (REQ-002 R-108, T2311; ThreatIntelFeed.md): the scanner's
 * not-matched words first (`vulnCoverage`, "N of M sources matched" before them), as before; else, with package
 * findings in scope (`findings`, the scanned and hand-added ones) but no entry (no CVE behind any, `rowsByCve`),
 * `TI_NO_CVES`; else `TI_NO_FINDINGS`. `noCves` marks the second, for its test id.
 */
export function threatIntelEmpty(o: { findings: number; notMatched: { words: string; partial: string } }): { words: string; noCves: boolean } {
  if (o.notMatched.words) return { words: [o.notMatched.partial, o.notMatched.words].filter(Boolean).join(" · "), noCves: false };
  if (o.findings > 0) return { words: TI_NO_CVES, noCves: true };
  return { words: TI_NO_FINDINGS, noCves: false };
}

/** Grype's own age limit for its vulnerability database: 5 days (REQ-002 R-116). */
export const GRYPE_DB_FRESH_H = 120;

/** The Feeds page's Grype row: the build time (ms) and record count reported, null where not known, and why. */
export interface GrypeDb { built: number | null; rows: number | null; reason: string }

/**
 * What the SBOM scans connection last reported of the vulnerability database (REQ-002 R-116;
 * ThreatIntelFeed.md "The Grype row"): `row` is the newest report's text, null when there is none (a
 * new install, or an organisation without that connection). The text is JSON,
 * `{"built":"<RFC 3339>","rows":<n|null>,"reason":"<words>"}`. Never a stand-in for a value not reported.
 */
export function grypeDbStatus(row: { text: unknown } | null): GrypeDb {
  const no = (reason: string): GrypeDb => ({ built: null, rows: null, reason });
  if (!row) return no("not reported: the SBOM scans connection reports it, and it has not in this organisation");
  let v: any;
  try { v = typeof row.text === "string" ? JSON.parse(row.text) : null; } catch { v = null; }
  if (!v || typeof v !== "object" || Array.isArray(v)) return no("not readable");
  const reason = typeof v.reason === "string" ? v.reason : "";
  const built = typeof v.built === "string" && v.built ? Date.parse(v.built) : NaN;
  if (Number.isNaN(built)) return no(reason || "not readable");
  return { built, rows: Number.isSafeInteger(v.rows) && v.rows >= 0 ? v.rows : null, reason };
}
