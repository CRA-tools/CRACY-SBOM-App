"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";

// Entry: the app's frame (/app) checks the session itself — exchanging the
// console sign-in, or sending the person to it (lib/session.ts).
export default function Home() {
  const router = useRouter();

  useEffect(() => {
    router.replace("/app");
  }, [router]);

  return (
    <main style={{ display: "grid", placeItems: "center", height: "100vh" }}>
      <p style={{ opacity: 0.8 }}>Loading…</p>
    </main>
  );
}
