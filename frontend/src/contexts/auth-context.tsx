"use client";

import {
  createContext,
  useContext,
  useState,
  useEffect,
  useCallback,
  type ReactNode,
} from "react";

import { API_BASE, installApiFetchDefaults, setSessionToken } from "@/lib/api-client";

const LEGACY_TOKEN_KEY = "td_token";

function stringifyErrorDetail(detail: unknown): string {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail
      .map((item) => stringifyErrorDetail(item))
      .filter(Boolean)
      .join("; ");
  }
  if (detail && typeof detail === "object") {
    const record = detail as Record<string, unknown>;
    const nestedMessage = record.message ?? record.msg ?? record.detail;
    if (nestedMessage) return stringifyErrorDetail(nestedMessage);

    const field = Array.isArray(record.loc) ? record.loc.join(".") : record.loc;
    const type = typeof record.type === "string" ? ` (${record.type})` : "";
    if (field) return `${field}: ${JSON.stringify(record)}${type}`;

    try {
      return JSON.stringify(detail);
    } catch {
      return "Unexpected error";
    }
  }
  return "";
}

async function getErrorMessage(res: Response, fallback: string): Promise<string> {
  try {
    const err = await res.json();
    return stringifyErrorDetail(err.detail ?? err.message ?? err) || fallback;
  } catch {
    return fallback;
  }
}

export interface User {
  id: string;
  email: string;
  name: string;
  avatar_url?: string | null;
  role: string;       // "admin" | "user"
  credits: number;
  auth_provider: string;
}

interface AuthContextType {
  user: User | null;
  /**
   * True once a session has been established. The credential itself lives in
   * an HttpOnly cookie and is never readable from JavaScript.
   */
  isAuthenticated: boolean;
  isLoading: boolean;
  isAdmin: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (email: string, password: string, name: string) => Promise<void>;
  loginWithGoogle: (credential: string) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

interface AuthResponse {
  user: User;
  token?: string;
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  const isAuthenticated = user !== null;
  const isAdmin = user?.role === "admin";

  const fetchMe = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/api/auth/me`);
      if (res.ok) {
        setUser(await res.json());
        return;
      }

      // Migration path: a session created before the HttpOnly cookie existed
      // is still stored in localStorage. Use it once, keep it in memory only,
      // then delete the persisted copy. The next login sets the cookie.
      const legacyToken =
        typeof window !== "undefined"
          ? window.localStorage.getItem(LEGACY_TOKEN_KEY)
          : null;

      if (legacyToken) {
        const legacy = await fetch(`${API_BASE}/api/auth/me`, {
          headers: { Authorization: `Bearer ${legacyToken}` },
        });
        if (legacy.ok) {
          setUser(await legacy.json());
          setSessionToken(legacyToken);
        }
        window.localStorage.removeItem(LEGACY_TOKEN_KEY);
        return;
      }

      setUser(null);
    } catch {
      // Network error — leave the session unresolved rather than guessing.
      setUser(null);
    } finally {
      setIsLoading(false);
    }
  }, []);

  // Install cookie/CSRF defaults before anything can issue a request, then
  // rehydrate the session from the HttpOnly cookie.
  useEffect(() => {
    installApiFetchDefaults();

    async function initializeSession() {
      await fetchMe();
    }

    void initializeSession();
  }, [fetchMe]);

  const establishSession = useCallback(async (res: Response) => {
    if (!res.ok) {
      throw new Error(await getErrorMessage(res, "Request failed"));
    }
    const data = (await res.json()) as AuthResponse;
    // The token is kept in memory for the current tab only: it lets the
    // WebSocket pass a credential when the handshake is cross-origin, and is
    // gone after a reload (the cookie re-authenticates instead).
    setSessionToken(data.token ?? null);
    setUser(data.user);
  }, []);

  const login = useCallback(
    async (email: string, password: string) => {
      const res = await fetch(`${API_BASE}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      await establishSession(res);
    },
    [establishSession],
  );

  const register = useCallback(
    async (email: string, password: string, name: string) => {
      const res = await fetch(`${API_BASE}/api/auth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password, name }),
      });
      await establishSession(res);
    },
    [establishSession],
  );

  const loginWithGoogle = useCallback(
    async (credential: string) => {
      const res = await fetch(`${API_BASE}/api/auth/google`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ credential }),
      });
      await establishSession(res);
    },
    [establishSession],
  );

  const logout = useCallback(() => {
    // Clear the server-side session cookie. Best effort: local state is
    // cleared regardless so the UI never keeps a stale identity.
    void fetch(`${API_BASE}/api/auth/logout`, { method: "POST" }).catch(() => {});
    setSessionToken(null);
    setUser(null);
    if (typeof window !== "undefined") {
      window.localStorage.removeItem(LEGACY_TOKEN_KEY);
    }
  }, []);

  return (
    <AuthContext.Provider
      value={{ user, isAuthenticated, isLoading, isAdmin, login, register, loginWithGoogle, logout }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextType {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}
