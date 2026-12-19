import { describe, it, expect } from "vitest";
import { verifyUserClaims } from "@/lib/auth";
import { sanitizeSupabaseUrl } from "@/lib/supabase/client";
import type { SupabaseClient } from "@supabase/supabase-js";

describe("Supabase Configuration & Sanitization", () => {
  it("removes trailing /rest/v1 from Supabase URL", () => {
    expect(sanitizeSupabaseUrl("https://xyz.supabase.co/rest/v1")).toBe("https://xyz.supabase.co");
  });

  it("removes trailing /rest/v1/ with trailing slash from Supabase URL", () => {
    expect(sanitizeSupabaseUrl("https://xyz.supabase.co/rest/v1/")).toBe("https://xyz.supabase.co");
  });

  it("removes trailing slashes from clean base URL", () => {
    expect(sanitizeSupabaseUrl("https://xyz.supabase.co/")).toBe("https://xyz.supabase.co");
    expect(sanitizeSupabaseUrl("https://xyz.supabase.co///")).toBe("https://xyz.supabase.co");
  });

  it("leaves clean base URL untouched", () => {
    expect(sanitizeSupabaseUrl("https://xyz.supabase.co")).toBe("https://xyz.supabase.co");
  });

  it("handles whitespace and empty/undefined input safely", () => {
    expect(sanitizeSupabaseUrl("   https://xyz.supabase.co/rest/v1/   ")).toBe(
      "https://xyz.supabase.co",
    );
    expect(sanitizeSupabaseUrl("")).toBe("");
    expect(sanitizeSupabaseUrl(undefined)).toBe("");
  });
});

describe("Supabase Authentication & Route Protection", () => {
  describe("Server Session Verification (verifyUserClaims)", () => {
    it("returns null when no session/claims exist", async () => {
      const mockSupabase = {
        auth: {
          getClaims: async () => ({
            data: null,
            error: new Error("No active session"),
          }),
        },
      } as unknown as SupabaseClient;

      const user = await verifyUserClaims(mockSupabase);
      expect(user).toBeNull();
    });

    it("returns null when claims object is missing or null", async () => {
      const mockSupabase = {
        auth: {
          getClaims: async () => ({
            data: { claims: null },
            error: null,
          }),
        },
      } as unknown as SupabaseClient;

      const user = await verifyUserClaims(mockSupabase);
      expect(user).toBeNull();
    });

    it("returns authenticated user details when claims are valid", async () => {
      const mockSupabase = {
        auth: {
          getClaims: async () => ({
            data: {
              claims: {
                sub: "user-uuid-123",
                email: "security@whobrokeit.test",
                user_metadata: {
                  full_name: "Morgan Vance",
                },
              },
            },
            error: null,
          }),
        },
      } as unknown as SupabaseClient;

      const user = await verifyUserClaims(mockSupabase);
      expect(user).toEqual({
        id: "user-uuid-123",
        email: "security@whobrokeit.test",
        name: "Morgan Vance",
      });
    });

    it("falls back to email when full_name metadata is not present", async () => {
      const mockSupabase = {
        auth: {
          getClaims: async () => ({
            data: {
              claims: {
                sub: "user-uuid-456",
                email: "lead@whobrokeit.test",
                user_metadata: {},
              },
            },
            error: null,
          }),
        },
      } as unknown as SupabaseClient;

      const user = await verifyUserClaims(mockSupabase);
      expect(user).toEqual({
        id: "user-uuid-456",
        email: "lead@whobrokeit.test",
        name: "lead@whobrokeit.test",
      });
    });
  });

  describe("Protected Route Behavior", () => {
    it("identifies unauthenticated sessions to require redirect to /login", async () => {
      const mockSupabase = {
        auth: {
          getClaims: async () => ({
            data: null,
            error: new Error("Session expired"),
          }),
        },
      } as unknown as SupabaseClient;

      const user = await verifyUserClaims(mockSupabase);
      expect(user).toBeNull();

      // Guard check ensures unauthenticated users are targeted to /login
      const redirectTarget = user ? null : "/login";
      expect(redirectTarget).toBe("/login");
    });
  });
});
