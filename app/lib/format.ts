// Shared number/time formatting + axis-tick helpers for the chart widgets
// (TrendChart, StateTimeline). Pure functions, no React.

/** Fixed-decimals locale formatting (legacy TrendChart behavior). */
export function fmtNum(n: number, digits = 0): string {
  if (n == null || Number.isNaN(n)) return "—";
  return n.toLocaleString(undefined, { minimumFractionDigits: digits, maximumFractionDigits: digits });
}

/** A stored value as a screen shows it (platform REQ-003 DATA-109 (2)): up to 6
 *  decimal places, trailing zeros dropped; a non-zero value that 6 places would
 *  show as 0 is rounded to its first significant digit; never e-notation. Every
 *  rounding is half away from zero on String(v), never on the binary double.
 *  `grouping` groups the integer part with the locale's marks (as
 *  toLocaleString did). Edit fields and downloads keep the full value. The
 *  console's copy is formatNumber (frontend/app/Utils/formatNumber.ts); one Jest
 *  value table runs through both. */
export function fmtValue(v: number, opts: { grouping?: boolean; locale?: string } = {}): string {
  if (!Number.isFinite(v)) return String(v);
  if (v === 0) return "0";
  const [int0, frac0] = plainDigits(Math.abs(v));
  let [int, frac] = roundAt(int0, frac0, 6);
  if (/^0*$/.test(int + frac)) [int, frac] = roundAt(int0, frac0, frac0.search(/[1-9]/) + 1);
  frac = frac.replace(/0+$/, "");
  let intText = int;
  let mark = ".";
  if (opts.grouping) {
    const nf = new Intl.NumberFormat(opts.locale);
    intText = nf.format(BigInt(int));
    mark = nf.formatToParts(1.5).find((p) => p.type === "decimal")?.value ?? ".";
  }
  return (v < 0 ? "-" : "") + intText + (frac ? mark + frac : "");
}

/** A non-negative finite number as plain digits: "1e-7" → ["0", "0000001"]. */
function plainDigits(abs: number): [string, string] {
  const m = /^(\d+)(?:\.(\d+))?(?:e([+-]\d+))?$/.exec(String(abs));
  if (!m) return [String(abs), ""];
  const d = m[1] + (m[2] ?? "");
  const point = m[1].length + (m[3] ? Number(m[3]) : 0);
  let int: string;
  let frac: string;
  if (point <= 0) {
    int = "0";
    frac = "0".repeat(-point) + d;
  } else if (point >= d.length) {
    int = d + "0".repeat(point - d.length);
    frac = "";
  } else {
    int = d.slice(0, point);
    frac = d.slice(point);
  }
  return [int.replace(/^0+(?=\d)/, ""), frac];
}

/** Round the decimal int.frac half away from zero to `places` places. */
function roundAt(int: string, frac: string, places: number): [string, string] {
  if (frac.length <= places) return [int, frac];
  const kept = (int + frac.slice(0, places)).split("");
  if (frac.charCodeAt(places) >= 53 /* "5" */) {
    let i = kept.length - 1;
    while (i >= 0 && kept[i] === "9") kept[i--] = "0";
    if (i >= 0) kept[i] = String(Number(kept[i]) + 1);
    else kept.unshift("1");
  }
  const all = kept.join("");
  return [all.slice(0, all.length - places), all.slice(all.length - places)];
}

/** SI-prefixed value for compact axis ticks: 12300 → "12.3k". A value a person
 *  reads off (a tooltip, the legend) uses fmtValue instead (DATA-109). */
export function fmtSI(n: number, digits = 1): string {
  if (n == null || Number.isNaN(n)) return "—";
  const abs = Math.abs(n);
  if (abs >= 1e9) return trimZeros((n / 1e9).toFixed(digits)) + "G";
  if (abs >= 1e6) return trimZeros((n / 1e6).toFixed(digits)) + "M";
  if (abs >= 1e3) return trimZeros((n / 1e3).toFixed(digits)) + "k";
  if (abs > 0 && abs < 0.01) return fmtValue(n); // DATA-109: no e-notation
  return trimZeros(n.toFixed(abs < 1 ? 2 : digits));
}

function trimZeros(s: string): string {
  return s.includes(".") ? s.replace(/\.?0+$/, "") : s;
}

/** SI tick formatting that keeps ADJACENT TICKS DISTINCT. `resolution` is the
 *  smallest difference that must stay visible (≈ axis span / split count).
 *  Plain fmtSI collapses a 1,050…1,134 axis into nine "1.1k" labels — here the
 *  decimals grow until the resolution survives the SI scaling. */
export function fmtSIRes(n: number, resolution: number): string {
  if (n == null || Number.isNaN(n)) return "—";
  const abs = Math.abs(n);
  const divisor = abs >= 1e9 ? 1e9 : abs >= 1e6 ? 1e6 : abs >= 1e3 ? 1e3 : 1;
  if (!(resolution > 0)) return fmtSI(n);
  const decimals = Math.min(3, Math.max(0, Math.ceil(-Math.log10(resolution / divisor))));
  const suffix = divisor === 1e9 ? "G" : divisor === 1e6 ? "M" : divisor === 1e3 ? "k" : "";
  if (divisor === 1 && abs > 0 && abs < 0.01) return fmtValue(n); // DATA-109: no e-notation
  return trimZeros((n / divisor).toFixed(divisor === 1 ? Math.max(decimals, abs < 1 ? 2 : 0) : decimals)) + suffix;
}

/** "1h 23m", "45s", "3d 4h" — for state-segment durations. */
export function fmtDuration(ms: number): string {
  if (ms < 0 || Number.isNaN(ms)) return "—";
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m${s % 60 ? ` ${s % 60}s` : ""}`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h${m % 60 ? ` ${m % 60}m` : ""}`;
  const d = Math.floor(h / 24);
  return `${d}d${h % 24 ? ` ${h % 24}h` : ""}`;
}

/** Nice 1-2-5 y-axis ticks covering [lo, hi]. */
export function niceTicks(lo: number, hi: number, count = 5): number[] {
  if (!(hi > lo)) return [lo];
  const rawStep = (hi - lo) / Math.max(1, count - 1);
  const mag = Math.pow(10, Math.floor(Math.log10(rawStep)));
  const norm = rawStep / mag;
  const step = (norm >= 5 ? 10 : norm >= 2 ? 5 : norm >= 1 ? 2 : 1) * mag;
  const start = Math.ceil(lo / step) * step;
  const out: number[] = [];
  for (let v = start; v <= hi + step * 1e-9; v += step) out.push(v);
  return out.length ? out : [lo];
}

/** Round time-tick steps, seconds → days. */
const TIME_STEPS_MS = [
  1_000, 5_000, 15_000, 30_000,
  60_000, 5 * 60_000, 15 * 60_000, 30 * 60_000,
  3_600_000, 3 * 3_600_000, 6 * 3_600_000, 12 * 3_600_000,
  86_400_000, 2 * 86_400_000, 7 * 86_400_000, 30 * 86_400_000,
];

/** Time-axis ticks at round boundaries covering [fromMs, toMs]. */
export function timeTicks(fromMs: number, toMs: number, target = 6): number[] {
  const span = toMs - fromMs;
  if (span <= 0) return [fromMs];
  let step = TIME_STEPS_MS[TIME_STEPS_MS.length - 1];
  for (const s of TIME_STEPS_MS) {
    if (span / s <= target) {
      step = s;
      break;
    }
  }
  // Align to local-time boundaries so labels read as round clock values.
  const tzOff = new Date(fromMs).getTimezoneOffset() * 60_000;
  const start = Math.ceil((fromMs - tzOff) / step) * step + tzOff;
  const out: number[] = [];
  for (let t = start; t <= toMs; t += step) out.push(t);
  return out;
}

/** Adaptive time-tick label: seconds under an hour, date beyond a day. */
export function fmtTimeTick(ms: number, spanMs: number): string {
  const d = new Date(ms);
  if (spanMs <= 3_600_000) {
    return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }
  if (spanMs <= 86_400_000) {
    return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  }
  return (
    d.toLocaleDateString(undefined, { month: "2-digit", day: "2-digit" }) +
    " " +
    d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })
  );
}

/** Full timestamp for tooltips (date shown only when the span crosses days). */
export function fmtTooltipTime(ms: number, spanMs: number): string {
  const d = new Date(ms);
  const time = d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  if (spanMs <= 86_400_000) return time;
  return d.toLocaleDateString(undefined, { month: "2-digit", day: "2-digit" }) + " " + time;
}

/** Snap an ideal bucket width (seconds) up to a "nice" ladder value. */
export function snapIntervalSec(idealSec: number): number {
  const LADDER = [1, 5, 15, 30, 60, 300, 900, 1800, 3600, 3 * 3600, 6 * 3600, 12 * 3600, 86400];
  for (const s of LADDER) if (idealSec <= s) return s;
  return LADDER[LADDER.length - 1];
}
