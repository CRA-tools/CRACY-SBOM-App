// natsClient.uploadFile: a builder places a file (an image or a PDF drawing) in
// the app (platform REQ-002 APP-152 (4), platform-foundation.md "One file for an
// app is at most 25 MiB").
//
//   POST /api/apps/:app/assets   Authorization: Bearer <console access token>
//     multipart field "file"
//     200 { xuid, url, file_name, mime_type, size }
//     anything else { error } — core's (or nginx's) own words: 413 past 25 MiB,
//     403 without Developer for the app, 404 another org's app, 415 a type it
//     does not take, 503 the access check could not be read.
//
// The bytes go over HTTP, never NATS. The route checks a console (Hydra)
// sign-in and Developer (REQ-005 D229, D275), which the app token does not
// carry, so the console token goes. Nothing is decided here: no size, type or
// access check of its own — core's answer is the one limit and the one set of
// words, and a refusal rejects with them as they are.
//
// The sign-in's own failures (T1700): a console token that cannot be had, or
// cannot be renewed, rejects with status 0 and the session's words; a 401 from
// core renews the console token once and sends the file once more. Nothing
// else is resent.

import { getApiUrl } from "./config";
import { refreshConsoleToken, validConsoleToken } from "./session";

/** A file stored in the app. */
export interface UploadedFile {
  /** The file's id (also its stored name's stem). */
  xuid: string;
  /** The relative link to keep, e.g. /api/apps/<app>/assets/<xuid>.png. */
  url: string;
  /** `url` made absolute for this page, for a preview now. */
  resolvedUrl: string;
  /** The name the file had on the person's computer. */
  fileName: string;
  /** The type core found in the bytes (image/png, application/pdf, ...). */
  mimeType: string;
  /** Stored size in bytes. */
  size: number;
}

/** A refused upload: `message` is the platform's own words, `status` the HTTP status (0: not reached). */
export class UploadError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "UploadError";
    this.status = status;
  }
}

/** The console token from get, or an UploadError with status 0 and the session's words. */
async function consoleToken(get: () => Promise<string>): Promise<string> {
  try {
    return await get();
  } catch (e) {
    throw new UploadError(0, (e as Error)?.message || "You are not signed in");
  }
}

type UploadReply = { xuid?: string; url?: string; file_name?: string; mime_type?: string; size?: number; error?: string };

/** One POST of the form; an unreachable platform is an UploadError with status 0. */
async function postFile(app: string, token: string, form: FormData): Promise<{ res: Response; data: UploadReply | null }> {
  let res: Response;
  try {
    res = await fetch(getApiUrl(`/api/apps/${encodeURIComponent(app)}/assets`), {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
      body: form,
    });
  } catch {
    throw new UploadError(0, "Could not reach the platform");
  }
  let data: UploadReply | null = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  return { res, data };
}

/** Upload file into app as the person signed in to the console. */
export async function uploadAppFile(app: string, file: File): Promise<UploadedFile> {
  if (!file) throw new UploadError(0, "Choose a file to upload");
  const token = await consoleToken(validConsoleToken);
  const form = new FormData();
  form.append("file", file);
  let { res, data } = await postFile(app, token, form);
  if (res.status === 401) {
    // The token looked valid here and core refused it: renew once, send once more.
    const renewed = await consoleToken(() => refreshConsoleToken(token));
    ({ res, data } = await postFile(app, renewed, form));
  }
  if (res.status !== 200 || !data?.url) {
    throw new UploadError(res.status, data?.error || `The upload was refused (HTTP ${res.status})`);
  }
  return {
    xuid: data.xuid ?? "",
    url: data.url,
    resolvedUrl: getApiUrl(data.url),
    fileName: data.file_name ?? file.name,
    mimeType: data.mime_type ?? "",
    size: data.size ?? 0,
  };
}
