"use client";

import { useEffect } from "react";

import { attemptStaleDeployReload, isStaleDeployChunkError } from "@/lib/chunk-recovery";

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  const isChunkError = isStaleDeployChunkError(error);

  useEffect(() => {
    if (isChunkError) {
      attemptStaleDeployReload();
    }
  }, [isChunkError]);

  return (
    <html lang="en">
      <body
        style={{
          margin: 0,
          minHeight: "100vh",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          padding: "24px",
          backgroundColor: "#f7f8fa",
          color: "#101828",
          fontFamily: "system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif",
        }}
      >
        <div
          style={{
            width: "100%",
            maxWidth: "420px",
            borderRadius: "8px",
            border: "1px solid #e4e7ec",
            backgroundColor: "#ffffff",
            padding: "24px",
            boxShadow: "0 1px 2px rgba(16, 24, 40, 0.04)",
          }}
        >
          <h1 style={{ margin: 0, fontSize: "16px", fontWeight: 600 }}>
            {isChunkError ? "Bisect was updated" : "Dashboard needs a reload"}
          </h1>
          <p style={{ margin: "8px 0 16px", fontSize: "13px", lineHeight: 1.5, color: "#475467" }}>
            {isChunkError
              ? "A new dashboard build was deployed while this tab sat open. Reload to continue."
              : "An unexpected client error interrupted this session. Reload to restore the dashboard."}
          </p>
          <div style={{ display: "flex", gap: "8px" }}>
            <button
              type="button"
              onClick={() => window.location.reload()}
              style={{
                height: "32px",
                padding: "0 14px",
                borderRadius: "6px",
                border: "none",
                backgroundColor: "#fe661a",
                color: "#ffffff",
                fontSize: "12.5px",
                fontWeight: 500,
                cursor: "pointer",
              }}
            >
              Reload page
            </button>
            {!isChunkError && (
              <button
                type="button"
                onClick={() => reset()}
                style={{
                  height: "32px",
                  padding: "0 12px",
                  borderRadius: "6px",
                  border: "1px solid #d0d5dd",
                  backgroundColor: "#ffffff",
                  color: "#475467",
                  fontSize: "12px",
                  fontWeight: 500,
                  cursor: "pointer",
                }}
              >
                Try again
              </button>
            )}
          </div>
        </div>
      </body>
    </html>
  );
}
