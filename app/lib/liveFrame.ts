// -----------------------------------------------------------------------------
// File: app/lib/liveFrame.ts
// Description: the live frames a page's subscribe() reads, as pure functions —
// no imports, so the rules are testable without a browser or a NATS connection
// (frontend/app/Utils/liveFrame.test.ts imports this file by path).
//
// Two streams, on two subjects (REQ-003 DATA-46):
//   live.edge.<edge>.node.<TableSpace>           data: {tag_xuid, value, timestamp}
//   live.edge.<edge>.node.<TableSpace>.progress  a running script's api.emit_progress
//                                                {tag_xuid, value, timestamp, _progress:true}
// A progress frame is never on the data subject, so the data reader below never
// sees one; and it is read only when a page asks (onProgress).
//
// Through the app (platform REQ-005 D314): a page's session subscribes the
// member's own relay, on which its app republishes those frames unchanged for
// the TableSpaces its live watch passed:
//   livedata.edge.<edge>.node.<app>.member.<member>.ts.<TableSpace>.v
//   livedata.edge.<edge>.node.<app>.member.<member>.ts.<TableSpace>.progress
// The old subjects above are subscribed only on an edge that does not relay.
// -----------------------------------------------------------------------------

// A parsed data frame IS one of the updates subscribe() hands a page, so it has
// the same open shape as that contract (LiveTagUpdate in sourceClient.ts and
// @datumspace/live): this file imports nothing, so it states the index
// signature itself rather than extending LiveTagUpdate.
export interface LiveFrameUpdate {
  tablespaceXUID: string;
  tagXUID: string;
  value: unknown;
  timestamp: number;
  [k: string]: unknown;
}

/** One api.emit_progress report: the script's payload, for the TableSpace it ran in. */
export interface ProgressUpdate {
  tablespaceXUID: string;
  value: unknown;
  timestamp: number;
}

export const liveSubject = (edgeXUID: string, tablespaceXUID: string) =>
  `live.edge.${edgeXUID}.node.${tablespaceXUID}`;

export const progressSubject = (edgeXUID: string, tablespaceXUID: string) =>
  `${liveSubject(edgeXUID, tablespaceXUID)}.progress`;

/** The member's relay of a TableSpace's live values (REQ-005 D314). */
export const liveRelaySubject = (edgeXUID: string, appXUID: string, member: string, tablespaceXUID: string) =>
  `livedata.edge.${edgeXUID}.node.${appXUID}.member.${member}.ts.${tablespaceXUID}.v`;

/** The member's relay of a TableSpace's script progress (REQ-005 D314). */
export const liveRelayProgressSubject = (edgeXUID: string, appXUID: string, member: string, tablespaceXUID: string) =>
  `livedata.edge.${edgeXUID}.node.${appXUID}.member.${member}.ts.${tablespaceXUID}.progress`;

function frameTimestamp(data: Record<string, unknown>): number {
  return typeof data.timestamp === "number" ? data.timestamp :
    typeof data._system_ts === "number" ? data._system_ts :
      typeof data.ts === "number" ? data.ts : Date.now();
}

/** A data frame: one update for `{tag_xuid, value}`, else one per tag of a wide frame. */
export function parseDataFrame(tablespaceXUID: string, data: Record<string, unknown>): LiveFrameUpdate[] {
  const timestamp = frameTimestamp(data);
  if (data.tag_xuid !== undefined && data.value !== undefined) {
    return [{ tablespaceXUID, tagXUID: String(data.tag_xuid), value: data.value, timestamp }];
  }
  // Fallback: a wide frame with one key per tag (no tag_xuid wrapper).
  const ignore = new Set(["_system_ts", "_seq", "_timestamp", "timestamp", "edge_xuid"]);
  const updates: LiveFrameUpdate[] = [];
  for (const [k, v] of Object.entries(data)) {
    if (!ignore.has(k) && v !== null && v !== undefined) {
      updates.push({ tablespaceXUID, tagXUID: k, value: v, timestamp });
    }
  }
  return updates;
}

/** A progress frame, or null for anything on the progress subject that is not one. */
export function parseProgressFrame(tablespaceXUID: string, data: Record<string, unknown>): ProgressUpdate | null {
  if (data._progress !== true || data.value === undefined) return null;
  return { tablespaceXUID, value: data.value, timestamp: frameTimestamp(data) };
}
