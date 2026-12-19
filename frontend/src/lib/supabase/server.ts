import { createServerClient } from "@supabase/ssr";
import type { SupabaseClient } from "@supabase/supabase-js";
import { getCookies, setCookie, setResponseHeader } from "@tanstack/react-start/server";
import { sanitizeSupabaseUrl } from "./client";

export function createClient(): SupabaseClient {
  const metaEnv = import.meta.env as Record<string, string | undefined>;
  const rawUrl = process.env["VITE_SUPABASE_URL"] ?? metaEnv["VITE_SUPABASE_URL"];
  const rawKey =
    process.env["VITE_SUPABASE_PUBLISHABLE_KEY"] ?? metaEnv["VITE_SUPABASE_PUBLISHABLE_KEY"];

  const url = sanitizeSupabaseUrl(rawUrl);
  const key = rawKey?.trim() ?? "";

  return createServerClient(url, key, {
    cookies: {
      getAll() {
        return Object.entries(getCookies()).map(([name, value]) => ({
          name,
          value,
        }));
      },
      setAll(cookies, headers) {
        cookies.forEach(({ name, value, options }) => {
          setCookie(name, value, options);
        });

        Object.entries(headers).forEach(([name, value]) => {
          setResponseHeader(name, value);
        });
      },
    },
  });
}
