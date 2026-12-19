import { createServerFn } from "@tanstack/react-start";
import { createClient } from "@/lib/supabase/server";
import type { SupabaseClient } from "@supabase/supabase-js";

export interface AuthUser {
  id: string;
  email: string;
  name: string;
}

/**
 * Extracts and verifies the authenticated user from Supabase claims.
 */
export async function verifyUserClaims(supabase: SupabaseClient): Promise<AuthUser | null> {
  const { data, error } = await supabase.auth.getClaims();
  if (error || !data?.claims) return null;
  const claims = data.claims;
  return {
    id: claims.sub as string,
    email: (claims.email as string) ?? "",
    name:
      ((claims.user_metadata as Record<string, unknown> | undefined)?.["full_name"] as string) ??
      (claims.email as string) ??
      "",
  };
}

/**
 * Server function that verifies the current session via Supabase JWT claims.
 * Returns the authenticated user's id, email, and display name, or null if
 * the session is invalid or missing.
 */
export const getAuthUser = createServerFn({ method: "GET" }).handler(async () => {
  const supabase = createClient();
  return verifyUserClaims(supabase);
});
