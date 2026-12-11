/**
 * API client helpers.
 *
 * The browser session lives in an HttpOnly cookie, so JavaScript never sees
 * the JWT. Two things are still required on every API call:
 *
 *   1. `credentials: "include"` so the cookie is sent, including cross-port
 *      local development against a separate API origin.
 *   2. An `X-CSRF-Token` header on state-changing requests, copied from the
 *      readable `td_csrf` cookie. A cross-site attacker cannot read that
 *      cookie, so it cannot forge the header.
 *
 * `installApiFetchDefaults()` applies both once, globally, for requests that
 * target the API origin. Requests to other origins are passed through
 * untouched.
 */

export const API_BASE =
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

const UNSAFE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/** Read the CSRF companion cookie. Returns "" when absent (e.g. on the server). */
export function csrfToken(): string {
  if (typeof document === "undefined") return "";
  const match = document.cookie.match(/(?:^|;\s*)td_csrf=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : "";
}

type FetchInput = string | URL | Request;

let sessionToken: string | null = null;

/**
 * Keep the current tab's JWT in memory only. It is never persisted: the
 * durable credential is the HttpOnly session cookie.
 */
export function setSessionToken(token: string | null): void {
  sessionToken = token;
}

export function getSessionToken(): string | null {
  return sessionToken;
}

/** Append the in-memory token as a query parameter, for WebSocket handshakes. */
export function withSessionToken(url: string): string {
  if (!sessionToken) return url;
  const separator = url.includes("?") ? "&" : "?";
  return `${url}${separator}token=${encodeURIComponent(sessionToken)}`;
}

function resolveUrl(input: FetchInput): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

let installed = false;

/**
 * Wrap `window.fetch` so API calls always send cookies and the CSRF header.
 * Idempotent, and a no-op during server rendering.
 */
export function installApiFetchDefaults(): void {
  if (typeof window === "undefined" || installed) return;
  installed = true;

  const original = window.fetch.bind(window);

  window.fetch = async (input: FetchInput, init: RequestInit = {}) => {
    const url = resolveUrl(input);
    if (!url.startsWith(API_BASE)) {
      return original(input as RequestInfo, init);
    }

    const method = (init.method || "GET").toUpperCase();
    const next: RequestInit = { ...init, credentials: "include" };

    if (UNSAFE_METHODS.has(method)) {
      const headers = new Headers(init.headers || {});
      const csrf = csrfToken();
      if (csrf && !headers.has("X-CSRF-Token")) {
        headers.set("X-CSRF-Token", csrf);
      }
      next.headers = headers;
    }

    return original(input as RequestInfo, next);
  };
}

// Installing at module load guarantees the wrapper is in place before any
// component effect can issue a request, including pages that fetch on mount
// such as /share/[id]. Safe to call again from AuthProvider.
if (typeof window !== "undefined") {
  installApiFetchDefaults();
}
