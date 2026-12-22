// @datumspace/live — types-only module for page source. Source pages do
// `import type { LiveTagUpdate } from "@datumspace/live"`; TS erases it at build.

export interface LiveTagUpdate {
  tagXUID: string;
  value: unknown;
  timestamp?: number;
  [k: string]: unknown;
}
