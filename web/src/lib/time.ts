/**
 * Consistent browser-local timestamp and UTC-schedule formatting helpers.
 *
 * Backend timestamps are stored in UTC; naive ISO strings without an explicit
 * timezone offset are normalized as UTC before converting to the user's local
 * timezone via `Intl.DateTimeFormat`.
 */

const ISO_NO_TZ_RE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?$/;
const DATE_ONLY_RE = /^\d{4}-\d{2}-\d{2}$/;

export function parseTimestamp(iso: string | null | undefined): Date | null {
  if (!iso) return null;
  const trimmed = iso.trim();
  if (!trimmed) return null;
  if (DATE_ONLY_RE.test(trimmed)) {
    const [y, m, d] = trimmed.split("-").map(Number);
    const localDate = new Date(y, m - 1, d);
    return Number.isNaN(localDate.getTime()) ? null : localDate;
  }
  const normalized = ISO_NO_TZ_RE.test(trimmed)
    ? `${trimmed.replace(" ", "T")}Z`
    : trimmed;
  const dt = new Date(normalized);
  return Number.isNaN(dt.getTime()) ? null : dt;
}

/**
 * Compact local date + time (e.g. `Dec 11, 4:37 PM` or `Dec 11, 2025, 4:37 PM`).
 * Omits the year when matching the user's current local year unless requested.
 */
export function formatLocalDateTime(
  iso: string | null | undefined,
  opts?: { includeYear?: boolean; includeTz?: boolean; fallback?: string }
): string {
  const fallback = opts?.fallback ?? "—";
  const dt = parseTimestamp(iso);
  if (!dt) return fallback;
  const nowYear = new Date().getFullYear();
  const showYear = opts?.includeYear ?? dt.getFullYear() !== nowYear;
  const formatOpts: Intl.DateTimeFormatOptions = {
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  };
  if (showYear) formatOpts.year = "numeric";
  if (opts?.includeTz) formatOpts.timeZoneName = "short";
  return dt.toLocaleString("en-US", formatOpts);
}

/**
 * Full local date, time, and short timezone abbreviation for hover tooltips
 * (e.g. `Dec 11, 2026, 4:37 PM EST`).
 */
export function formatLocalDateTimeFull(iso: string | null | undefined): string {
  const dt = parseTimestamp(iso);
  if (!dt) return "";
  return dt.toLocaleString("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
    hour: "numeric",
    minute: "2-digit",
    timeZoneName: "short",
  });
}

/**
 * Local time with short timezone name (e.g. `4:37 PM EST`).
 */
export function formatLocalTime(iso: string | null | undefined, fallback = ""): string {
  const dt = parseTimestamp(iso);
  if (!dt) return fallback;
  return dt.toLocaleTimeString("en-US", {
    hour: "numeric",
    minute: "2-digit",
    timeZoneName: "short",
  });
}

/**
 * Local date (e.g. `Dec 11, 2026`).
 */
export function formatLocalDate(iso: string | null | undefined, fallback = "—"): string {
  const dt = parseTimestamp(iso);
  if (!dt) return fallback;
  return dt.toLocaleDateString("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
  });
}

/**
 * Relative elapsed time (e.g. `5m ago`, `2h ago`, `3d ago`), safely normalizing
 * UTC ISO strings before computing elapsed seconds.
 */
export function formatRelativeTime(iso: string | null | undefined, fallback = "Never"): string {
  if (!iso) return fallback;
  const dt = parseTimestamp(iso);
  if (!dt) return "—";
  const diffSec = Math.max(0, Math.round((Date.now() - dt.getTime()) / 1000));
  if (diffSec < 45) return "just now";
  if (diffSec < 3600) return `${Math.round(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.round(diffSec / 3600)}h ago`;
  return `${Math.round(diffSec / 86400)}d ago`;
}

/**
 * Convert a daily UTC schedule hour (e.g. `06:00 UTC`) into the user's local
 * time with timezone abbreviation (e.g. `1:00 AM EST`).
 */
function resolvedBrowserTimeZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}

export function formatLocalDailyHour(
  hourUtc: number,
  minuteUtc = 0
): { local: string; utc: string; isUtc: boolean } {
  const safeHour = ((Math.trunc(hourUtc) % 24) + 24) % 24;
  const safeMinute = ((Math.trunc(minuteUtc) % 60) + 60) % 60;
  const hh = String(safeHour).padStart(2, "0");
  const mm = String(safeMinute).padStart(2, "0");
  const utc = `${hh}:${mm} UTC`;

  const sample = new Date();
  sample.setUTCHours(safeHour, safeMinute, 0, 0);
  const tz = resolvedBrowserTimeZone();
  const isUtc = tz === "UTC" || tz === "Etc/UTC" || tz === "GMT";
  const local = isUtc
    ? utc
    : sample.toLocaleTimeString("en-US", {
        hour: "numeric",
        minute: "2-digit",
        timeZoneName: "short",
      });
  return { local, utc, isUtc };
}

/**
 * Convert a weekly UTC schedule (Python weekday `0 = Monday .. 6 = Sunday`,
 * `hourUtc = 0..23`) into the user's local weekday and local time + timezone
 * (e.g. Monday 07:00 UTC -> `Mondays at 2:00 AM EST` in New York or
 * `Sundays at 11:00 PM PST` in Los Angeles).
 */
export function formatLocalWeeklySchedule(
  weekdayUtc: number,
  hourUtc: number,
  minuteUtc = 0
): { weekday: string; pluralWeekday: string; time: string; utc: string; isUtc: boolean } {
  const pyDay = ((Math.trunc(weekdayUtc) % 7) + 7) % 7;
  const safeHour = ((Math.trunc(hourUtc) % 24) + 24) % 24;
  const safeMinute = ((Math.trunc(minuteUtc) % 60) + 60) % 60;
  // JS getUTCDay(): 0=Sun..6=Sat -> Python Monday=0 maps to JS 1, Sunday=6 maps to JS 0.
  const targetJsDay = (pyDay + 1) % 7;
  const sample = new Date();
  const deltaDays = (targetJsDay - sample.getUTCDay() + 7) % 7;
  sample.setUTCDate(sample.getUTCDate() + deltaDays);
  sample.setUTCHours(safeHour, safeMinute, 0, 0);

  const hh = String(safeHour).padStart(2, "0");
  const mm = String(safeMinute).padStart(2, "0");
  const utcWeekday = sample.toLocaleDateString("en-US", { weekday: "long", timeZone: "UTC" });
  const utc = `${utcWeekday}s ${hh}:${mm} UTC`;

  const tz = resolvedBrowserTimeZone();
  const isUtc = tz === "UTC" || tz === "Etc/UTC" || tz === "GMT";
  const weekday = sample.toLocaleDateString("en-US", { weekday: "long" });
  const time = isUtc
    ? `${hh}:${mm} UTC`
    : sample.toLocaleTimeString("en-US", {
        hour: "numeric",
        minute: "2-digit",
        timeZoneName: "short",
      });

  return {
    weekday,
    pluralWeekday: `${weekday}s`,
    time,
    utc,
    isUtc,
  };
}
