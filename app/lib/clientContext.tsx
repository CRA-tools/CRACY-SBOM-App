"use client";

// Shared React context so the @datumspace components (which the rendered page
// imports) can reach the same live SourceClient the page gets as a prop. Works
// across the compiled-page boundary because React + this module are shimmed to
// the dev app's own instances.

import { createContext, useContext } from "react";
import type { SourceClient } from "./sourceClient";

export const NatsClientContext = createContext<SourceClient | null>(null);

export function useSourceClient(): SourceClient {
  const c = useContext(NatsClientContext);
  if (!c) throw new Error("useSourceClient: no NatsClientContext provider");
  return c;
}
