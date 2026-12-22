// vuln_status (otdots.sbom 1.2.2, platform T1921, CC-129): a scan that matched no vulnerabilities says why,
// and carries no total_vulns; a row without it (1.2.0) was matched. The pages never show 0 for it.
export const NOT_MATCHED: Record<string, string> = {
  waiting: "Not matched yet: this edge has no vulnerability database yet (it downloads one from grype.anchore.io; an offline edge needs its operator to load one)",
  predates: "Not matched: this edge's OtDots release cannot keep the vulnerability database; matching needs a newer release",
  off: "Not matched: Match vulnerabilities is off on the connection",
};

/** The words for one scan's empty Vulnerabilities tab: its reason, or "" when it was matched. */
export function notMatchedWords(status?: string): string {
  return status && status !== "matched" ? NOT_MATCHED[status] || NOT_MATCHED.waiting : "";
}

/** none: no source matched (show the words, never 0); partial: "N of M sources matched" while only some are.
 * otherFindings: findings from no connector scan (hand-added packages; an uploaded SBOM is a connector target); while there
 * are any, the dashboard has real counts to show, so it is never "none", only partial. */
export function vulnCoverage(metaByScan: Record<string, { vuln_status?: string }>, otherFindings = 0): { none: boolean; words: string; partial: string } {
  const all = Object.values(metaByScan);
  const out = all.filter((m) => m.vuln_status && m.vuln_status !== "matched");
  const why = ["waiting", "predates", "off"].find((k) => out.some((m) => m.vuln_status === k)) || (out.length ? "waiting" : "");
  const none = all.length > 0 && out.length === all.length && otherFindings === 0;
  return { none, words: why ? NOT_MATCHED[why] : "", partial: !none && out.length > 0 ? `${all.length - out.length} of ${all.length} sources matched` : "" };
}

/** A count tile's words beneath its number: "vulnerabilities not matched yet" with none matched, else its own words
 * after "N of M sources matched" while only some are (R-113: the KEV, EPSS and Fix Available tiles, T1982). */
export function tileWords(cov: { none: boolean; partial: string }, words: string): string {
  return cov.none ? "vulnerabilities not matched yet" : (cov.partial ? cov.partial + " · " : "") + words;
}
