"use client";

import { useCallback, useEffect, useRef, useState } from "react";

const DEFAULT_SLOW_AFTER_MS = 5 * 60_000; // 5 minutes without interaction -> slower cadence
const DEFAULT_PAUSE_AFTER_MS = 20 * 60_000; // 20 minutes without interaction -> pause background work
const ACTIVITY_THROTTLE_MS = 2_000;

/** Debounce rapidly changing values (e.g. search inputs) to avoid per-keystroke API storms. */
export function useDebouncedValue<T>(value: T, delayMs = 250): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const id = window.setTimeout(() => setDebounced(value), delayMs);
    return () => window.clearTimeout(id);
  }, [value, delayMs]);
  return debounced;
}

/** Tracks whether the current browser tab is visible. */
export function useDocumentVisible(): boolean {
  const [visible, setVisible] = useState(() =>
    typeof document === "undefined" ? true : document.visibilityState === "visible"
  );

  useEffect(() => {
    const onChange = () => {
      setVisible(document.visibilityState === "visible");
    };
    onChange();
    document.addEventListener("visibilitychange", onChange);
    return () => document.removeEventListener("visibilitychange", onChange);
  }, []);

  return visible;
}

/**
 * Tracks whether the user has been idle on this tab for at least `idleAfterMs`.
 * Uses throttled passive listeners so normal browsing causes zero React re-renders.
 */
export function useIdlePause(idleAfterMs = DEFAULT_PAUSE_AFTER_MS, enabled = true): {
  isIdle: boolean;
  lastActivityRef: React.MutableRefObject<number>;
  markActive: () => void;
} {
  const [isIdle, setIsIdle] = useState(false);
  const isIdleRef = useRef(false);
  const lastActivityRef = useRef(0);
  const timerRef = useRef<number | null>(null);

  const scheduleIdleTimer = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    if (!enabled || idleAfterMs <= 0) return;
    const elapsed = Date.now() - lastActivityRef.current;
    const remaining = Math.max(1_000, idleAfterMs - elapsed);
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      if (Date.now() - lastActivityRef.current >= idleAfterMs - 500) {
        isIdleRef.current = true;
        setIsIdle(true);
      } else {
        scheduleIdleTimer();
      }
    }, remaining);
  }, [enabled, idleAfterMs]);

  const markActive = useCallback(() => {
    const now = Date.now();
    if (!isIdleRef.current && now - lastActivityRef.current < ACTIVITY_THROTTLE_MS) {
      return;
    }
    lastActivityRef.current = now;
    if (isIdleRef.current) {
      isIdleRef.current = false;
      setIsIdle(false);
    }
    scheduleIdleTimer();
  }, [scheduleIdleTimer]);

  const wasEnabledRef = useRef(false);

  useEffect(() => {
    if (!enabled) {
      wasEnabledRef.current = false;
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
      if (isIdleRef.current) {
        isIdleRef.current = false;
        setIsIdle(false);
      }
      return;
    }
    if (!wasEnabledRef.current || lastActivityRef.current === 0) {
      lastActivityRef.current = Date.now();
      wasEnabledRef.current = true;
    }
    scheduleIdleTimer();
    const onActivity = () => markActive();
    const onVisibility = () => {
      if (document.visibilityState === "visible") {
        markActive();
      }
    };
    window.addEventListener("pointerdown", onActivity, { passive: true });
    window.addEventListener("keydown", onActivity, { passive: true });
    window.addEventListener("wheel", onActivity, { passive: true });
    window.addEventListener("touchstart", onActivity, { passive: true });
    window.addEventListener("focus", onActivity, { passive: true });
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
      window.removeEventListener("pointerdown", onActivity);
      window.removeEventListener("keydown", onActivity);
      window.removeEventListener("wheel", onActivity);
      window.removeEventListener("touchstart", onActivity);
      window.removeEventListener("focus", onActivity);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [enabled, markActive, scheduleIdleTimer]);

  return { isIdle, lastActivityRef, markActive };
}

export interface AdaptivePollOptions {
  /** Whether background polling should run at all. */
  enabled: boolean;
  /** Temporarily pause and abort any in-flight poll (e.g. while a user mutation is saving). */
  paused?: boolean;
  /** Normal polling interval while the user is actively using the tab. */
  intervalMs: number;
  /** Slower polling interval after the tab has had no interaction for `slowAfterMs`. */
  idleIntervalMs?: number;
  /** Milliseconds of inactivity before stepping down to `idleIntervalMs` (default 5 min). */
  slowAfterMs?: number;
  /** Milliseconds of inactivity before pausing polls completely until interaction (default 20 min). */
  pauseAfterIdleMs?: number;
  /** Minimum gap between polls before a focus/visibility return triggers a catch-up poll. */
  minFocusGapMs?: number;
  /** Poll callback receiving an AbortSignal cancelled on unmount, tab hide, or pause. */
  onPoll: (signal: AbortSignal) => Promise<void> | void;
}

/**
 * Sequential, visibility-aware, AbortController-backed polling hook.
 * Never overlaps in-flight requests, backs off on idle tabs, and pauses during user mutations.
 */
export function useAdaptivePoll({
  enabled,
  paused = false,
  intervalMs,
  idleIntervalMs,
  slowAfterMs = DEFAULT_SLOW_AFTER_MS,
  pauseAfterIdleMs = DEFAULT_PAUSE_AFTER_MS,
  minFocusGapMs = 5_000,
  onPoll,
}: AdaptivePollOptions): { isIdlePaused: boolean; wake: () => void } {
  const visible = useDocumentVisible();
  const { isIdle, lastActivityRef, markActive } = useIdlePause(pauseAfterIdleMs, enabled);
  const onPollRef = useRef(onPoll);
  onPollRef.current = onPoll;

  const lastCompletedMsRef = useRef(0);
  const inFlightRef = useRef(false);
  const activeCtrlRef = useRef<AbortController | null>(null);
  const timerRef = useRef<number | null>(null);

  const shouldRun = enabled && !paused && visible && !isIdle;

  const clearScheduled = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const abortInFlight = useCallback(() => {
    if (activeCtrlRef.current) {
      activeCtrlRef.current.abort();
      activeCtrlRef.current = null;
    }
  }, []);

  const wake = useCallback(() => {
    markActive();
  }, [markActive]);

  useEffect(() => {
    if (!shouldRun) {
      clearScheduled();
      abortInFlight();
      return;
    }

    let cancelled = false;
    const effectiveIdleMs = idleIntervalMs ?? Math.max(intervalMs * 3, 30_000);

    const nextDelay = (): number => {
      const idleFor = Date.now() - lastActivityRef.current;
      return idleFor >= slowAfterMs ? effectiveIdleMs : intervalMs;
    };

    const scheduleNext = () => {
      clearScheduled();
      if (cancelled) return;
      timerRef.current = window.setTimeout(() => {
        void runOnce();
      }, nextDelay());
    };

    const runOnce = async () => {
      if (cancelled || inFlightRef.current || document.visibilityState !== "visible") {
        if (!cancelled) scheduleNext();
        return;
      }
      inFlightRef.current = true;
      const ctrl = new AbortController();
      activeCtrlRef.current = ctrl;
      try {
        await onPollRef.current(ctrl.signal);
      } catch {
        // Callers handle/ignore their own transient poll errors.
      } finally {
        if (activeCtrlRef.current === ctrl) {
          activeCtrlRef.current = null;
        }
        inFlightRef.current = false;
        if (!cancelled && !ctrl.signal.aborted) {
          lastCompletedMsRef.current = Date.now();
          scheduleNext();
        }
      }
    };

    const onFocusOrVisible = () => {
      if (cancelled || document.visibilityState !== "visible" || inFlightRef.current) return;
      if (Date.now() - lastCompletedMsRef.current >= minFocusGapMs) {
        clearScheduled();
        void runOnce();
      }
    };

    // Wait one full interval on initial mount (pages already fetch initial data synchronously);
    // if resuming after being hidden/idle past minFocusGapMs, catch up immediately.
    if (lastCompletedMsRef.current > 0 && Date.now() - lastCompletedMsRef.current >= minFocusGapMs) {
      void runOnce();
    } else {
      lastCompletedMsRef.current = Date.now();
      scheduleNext();
    }

    window.addEventListener("focus", onFocusOrVisible);
    return () => {
      cancelled = true;
      clearScheduled();
      abortInFlight();
      window.removeEventListener("focus", onFocusOrVisible);
    };
  }, [
    shouldRun,
    intervalMs,
    idleIntervalMs,
    slowAfterMs,
    minFocusGapMs,
    lastActivityRef,
    clearScheduled,
    abortInFlight,
  ]);

  return { isIdlePaused: enabled && isIdle, wake };
}
