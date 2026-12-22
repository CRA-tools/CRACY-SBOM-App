// Whole-table reads of the app's Records TableSpaces with no row cap (T1945).
// A read with one big `limit` silently drops what lies past it; these read a
// page at a time by the table's primary key instead (the pattern T1940 gives
// the hand-added reads in sbomTargets.ts).

/** The part of the app's NATS client these reads use. */
export type RecordsClient = {
  queryRecords(o: { tablespaceXUID: string; query: Record<string, unknown> }): Promise<{ rows?: Record<string, unknown>[] } | null | undefined>;
};

/** One page: small enough for one reply. */
export const RECORD_PAGE = 1000;

/** Every row of the Records TableSpace ts, read RECORD_PAGE rows at a time in
 *  the order of its primary key `key` until a page comes back short. The next
 *  page is the rows after the last key read, not an offset, so a row written or
 *  deleted meanwhile moves none past a page's edge. A refused page throws. */
export async function readAllByKey(nc: RecordsClient, ts: string, key: string): Promise<Record<string, unknown>[]> {
  const rows: Record<string, unknown>[] = [];
  for (let after = ""; ; ) {
    const r = await nc.queryRecords({ tablespaceXUID: ts, query: {
      table: ts,
      ...(after ? { filter: { op: ">", field: key, value: after } } : {}),
      order_by: [{ target: { field: key }, direction: "ASC" }],
      limit: RECORD_PAGE,
    } });
    const page = (r?.rows ?? []) as Record<string, unknown>[];
    rows.push(...page);
    const last = String(page[page.length - 1]?.[key] ?? "");
    // A short page is the end; so is a page that got no further (no key, or the same one).
    if (page.length < RECORD_PAGE || !last || last === after) return rows;
    after = last;
  }
}

/** The row of the Records TableSpace ts whose primary key `key` is value, or
 *  undefined: the read asks for that key (an exact match) and one row. A
 *  refused read throws. */
export async function readRowByKey(nc: RecordsClient, ts: string, key: string, value: string): Promise<Record<string, unknown> | undefined> {
  const r = await nc.queryRecords({ tablespaceXUID: ts, query: { table: ts, filter: { op: "in", field: key, value: [value] }, limit: 1 } });
  return ((r?.rows ?? []) as Record<string, unknown>[]).find((row) => String(row[key] ?? "") === value);
}
