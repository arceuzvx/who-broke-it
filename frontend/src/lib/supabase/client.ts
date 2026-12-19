import { createBrowserClient } from "@supabase/ssr";
import type { SupabaseClient } from "@supabase/supabase-js";

/**
 * Normalizes a Supabase project URL by removing accidental trailing slashes
 * and trailing /rest/v1 path segments.
 */
export function sanitizeSupabaseUrl(url?: string): string {
  if (!url) return "";
  let clean = url.trim();
  clean = clean.replace(/\/rest\/v1\/?$/, "");
  clean = clean.replace(/\/+$/, "");
  return clean;
}

let browserClient: SupabaseClient | null = null;
let cachedUrl: string | null = null;
let cachedKey: string | null = null;

export function createClient(): SupabaseClient {
  const env = import.meta.env as Record<string, string | undefined>;
  const rawUrl = env["VITE_SUPABASE_URL"];
  const rawKey = env["VITE_SUPABASE_PUBLISHABLE_KEY"];

  const url = sanitizeSupabaseUrl(rawUrl);
  const key = rawKey?.trim() ?? "";

  // Return existing client only if configuration hasn't changed
  if (browserClient && cachedUrl === url && cachedKey === key) {
    return browserClient;
  }

  browserClient = createBrowserClient(url, key);
  cachedUrl = url;
  cachedKey = key;
  return browserClient;
}
