"use client";

// When an app's side menu folds behind a menu button (platform REQ-002 APP-138).
// One rule for both shells — the menu shell (an app with a menu page) and the
// plain list of pages in app/app/layout.tsx. Platform runtime: REGENERATED.

import React, { useEffect, useRef, useState } from "react";

/** The id the menu button's aria-controls names. */
export const SIDE_MENU_ID = "app-side-menu";

/** Below 600 px of window width the side menu folds. */
export const NARROW_SCREEN_QUERY = "(max-width: 599px)";

/** True while the window is narrower than 600 px. False until mounted, so the
 *  server render and the first paint are the wide layout. */
export function useNarrowScreen(): boolean {
  const [narrow, setNarrow] = useState(false);
  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return;
    const mq = window.matchMedia(NARROW_SCREEN_QUERY);
    const update = () => setNarrow(mq.matches);
    update();
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  }, []);
  return narrow;
}

/** Open/close state of the folded menu: Escape closes it, the window widening
 *  past 600 px closes it, and the page area is inert while it is open. A close
 *  by Escape, the button or the backdrop returns the focus to the button. */
export function useFoldedMenu(narrow: boolean, routeKey: string) {
  const [open, setOpen] = useState(false);
  const buttonRef = useRef<HTMLButtonElement | null>(null);
  const panelRef = useRef<HTMLElement | null>(null);
  const pageRef = useRef<HTMLDivElement | null>(null);
  // Closed by the button or the backdrop: the focus goes back to the button.
  const close = () => {
    setOpen(false);
    buttonRef.current?.focus();
  };
  // A route change (a page picked, or a link in an app's own menu) closes it.
  useEffect(() => { setOpen(false); }, [routeKey]);
  useEffect(() => { if (!narrow) setOpen(false); }, [narrow]);
  useEffect(() => {
    const page = pageRef.current;
    if (open) {
      page?.setAttribute("inert", "");
      panelRef.current?.focus();
    } else {
      page?.removeAttribute("inert");
    }
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        buttonRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open]);
  return { open, setOpen, close, buttonRef, panelRef, pageRef };
}

/** The fixed panel below the 48 px top bar, and the backdrop behind it. */
export const foldedPanelStyle = (width: number): React.CSSProperties => ({
  position: "fixed",
  top: 48,
  left: 0,
  // bottom, not a 100vh height: on a phone 100vh runs under the browser's toolbar.
  bottom: 0,
  width: "min(" + width + "px, 85vw)",
  zIndex: 1001,
  background: "var(--bg)",
  borderRight: "1px solid var(--border)",
  overflowY: "auto",
  outline: "none",
});
/** On a narrow screen the top bar stays at the top while the page scrolls, so the
 *  menu button is always in reach and the panel and backdrop (fixed at 48 px) meet it.
 *  z-index 1: above the page's own flow, under anything a page lays over it (the
 *  panel editor at 1000, an app's dialogs and drawers), so their controls stay in reach. */
export const foldedTopBarStyle: React.CSSProperties = {
  position: "sticky",
  top: 0,
  zIndex: 1,
};
/** On the shell's root while the bar is pinned: a page's own header that sticks to the
 *  window sticks below the bar with top: var(--apphead, 0px). Unset on a wide screen. */
export const foldedRootStyle = { "--apphead": "48px" } as React.CSSProperties;
export const foldedBackdropStyle: React.CSSProperties = {
  position: "fixed",
  top: 48,
  left: 0,
  right: 0,
  bottom: 0,
  zIndex: 1000,
  background: "var(--ink)",
  opacity: 0.35,
};
export const menuButtonStyle: React.CSSProperties = {
  display: "inline-flex",
  alignItems: "center",
  justifyContent: "center",
  width: 36,
  height: 36,
  flexShrink: 0,
  padding: 0,
  borderRadius: "var(--r-md)",
  border: "1px solid var(--border)",
  background: "var(--bg)",
  color: "var(--ink)",
  cursor: "pointer",
};

/** The menu button: labelled for screen readers, says whether the menu is open. */
export function MenuButton({ open, onToggle, buttonRef }: {
  open: boolean;
  onToggle: () => void;
  buttonRef: React.Ref<HTMLButtonElement>;
}) {
  return (
    <button
      ref={buttonRef}
      type="button"
      aria-label={open ? "Close menu" : "Open menu"}
      aria-expanded={open}
      aria-controls={SIDE_MENU_ID}
      onClick={onToggle}
      style={menuButtonStyle}
    >
      <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true" focusable="false">
        <path d="M2 4h14M2 9h14M2 14h14" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
      </svg>
    </button>
  );
}

