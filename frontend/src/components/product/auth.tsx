import { useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import { ArrowRight, ShieldCheck, Mail, CheckCircle2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Brand } from "./common";
import { createClient } from "@/lib/supabase/client";

export function AuthPage({ mode }: { mode: "login" | "signup" | "forgot" | "verify" }) {
  const navigate = useNavigate();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [sent, setSent] = useState(false);
  const [error, setError] = useState("");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const supabase = createClient();

      if (mode === "forgot") {
        const { error: resetError } = await supabase.auth.resetPasswordForEmail(email, {
          redirectTo: `${window.location.origin}/auth/callback?type=recovery`,
        });
        if (resetError) {
          setError(resetError.message);
          return;
        }
        setSent(true);
        return;
      }

      if (mode === "signup") {
        const { data, error: signUpError } = await supabase.auth.signUp({
          email,
          password,
          options: {
            data: { full_name: name },
            emailRedirectTo: `${window.location.origin}/auth/callback`,
          },
        });
        if (signUpError) {
          if (signUpError.message.toLowerCase().includes("rate limit")) {
            setError("Email rate limit exceeded. Please wait a few minutes before trying again.");
          } else if (signUpError.message.toLowerCase().includes("invalid path")) {
            setError(
              "Authentication service endpoint configuration error. Please check your Supabase project URL.",
            );
          } else {
            setError(signUpError.message);
          }
          return;
        }
        // If email confirmation is required, the user will not have a confirmed session
        if (data.user && !data.session) {
          await navigate({ to: "/verify-email" });
          return;
        }
        // If confirmation is disabled in Supabase, user is immediately signed in
        if (data.session) {
          await navigate({ to: "/app" });
          return;
        }
        await navigate({ to: "/verify-email" });
        return;
      }

      // Login
      const { error: signInError } = await supabase.auth.signInWithPassword({
        email,
        password,
      });
      if (signInError) {
        setError("Invalid email or password.");
        return;
      }
      await navigate({ to: "/app" });
    } catch {
      setError("An unexpected error occurred. Please try again.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-page">
      <aside className="auth-aside">
        <Link to="/">
          <Brand />
        </Link>
        <div className="auth-quote">
          <div className="eyebrow">
            <ShieldCheck size={15} />
            Evidence over assumptions
          </div>
          <h2>
            Your infrastructure has the evidence.
            <br />
            <span className="text-muted-foreground">We connect the dots.</span>
          </h2>
          <p className="body-copy">
            One workspace to connect the events, inspect the records and understand what happened.
          </p>
          <div className="flex gap-6 mt-9 text-[10px] text-subtle">
            <span>Read-only by design</span>
            <span>Traceable findings</span>
          </div>
        </div>
        <span className="text-subtle text-[10px]">© 2026 Who Broke It</span>
      </aside>
      <main className="auth-form-wrap">
        <div className="auth-form">
          {mode === "verify" ? (
            <>
              <Mail size={30} className="text-primary mb-5" />
              <h1>Check your email</h1>
              <p>
                We&apos;ve sent a verification link to your email address. Click the link to confirm
                your account and start investigating.
              </p>
              <Button asChild className="w-full">
                <Link to="/login">Back to log in</Link>
              </Button>
            </>
          ) : sent ? (
            <>
              <CheckCircle2 size={30} className="text-success mb-5" />
              <h1>Check your email</h1>
              <p>
                If an account exists with that email, we&apos;ve sent a password reset link. Check
                your inbox and follow the instructions.
              </p>
              <Button asChild className="w-full">
                <Link to="/login">Back to log in</Link>
              </Button>
            </>
          ) : (
            <>
              <h1>
                {mode === "signup"
                  ? "Create your account"
                  : mode === "forgot"
                    ? "Reset your password"
                    : "Welcome back"}
              </h1>
              <p>
                {mode === "signup"
                  ? "Start your first evidence-backed investigation."
                  : mode === "forgot"
                    ? "Enter your email and we'll send you a reset link."
                    : "Sign in to your investigation workspace."}
              </p>
              <form onSubmit={submit}>
                {mode === "signup" && (
                  <div className="form-field">
                    <label htmlFor="name">Full name</label>
                    <input
                      id="name"
                      required
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder="Alex Morgan"
                      autoComplete="name"
                    />
                  </div>
                )}
                <div className="form-field">
                  <label htmlFor="email">Work email</label>
                  <input
                    id="email"
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="you@company.com"
                    autoComplete="email"
                  />
                </div>
                {mode !== "forgot" && (
                  <div className="form-field">
                    <div className="flex justify-between">
                      <label htmlFor="password">Password</label>
                      {mode === "login" && (
                        <Link to="/forgot-password" className="text-primary text-[10px]">
                          Forgot password?
                        </Link>
                      )}
                    </div>
                    <input
                      id="password"
                      required
                      minLength={8}
                      type="password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="At least 8 characters"
                      autoComplete={mode === "signup" ? "new-password" : "current-password"}
                    />
                  </div>
                )}
                {error && (
                  <p role="alert" className="text-destructive text-xs mb-4">
                    {error}
                  </p>
                )}
                <Button type="submit" className="w-full" disabled={busy}>
                  {busy
                    ? "Please wait…"
                    : mode === "signup"
                      ? "Create account"
                      : mode === "forgot"
                        ? "Send reset link"
                        : "Log in"}
                  <ArrowRight />
                </Button>
              </form>
              {mode !== "forgot" && (
                <p className="text-center text-xs text-muted-foreground mt-6">
                  {mode === "login" ? "New to Who Broke It?" : "Already have an account?"}{" "}
                  <Link className="text-primary" to={mode === "login" ? "/signup" : "/login"}>
                    {mode === "login" ? "Get started" : "Log in"}
                  </Link>
                </p>
              )}
            </>
          )}
        </div>
      </main>
    </div>
  );
}
