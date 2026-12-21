import { useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import { ArrowRight, ShieldCheck, Mail, CheckCircle2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Brand } from "./common";
import { login, register } from "@/lib/api";

export function AuthPage({ mode }: { mode: "login" | "signup" | "forgot" | "verify" }) {
  const navigate = useNavigate();
  const [user_id, setUserId] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      if (mode === "signup") {
        await register(user_id, password);
        await navigate({ to: "/app" });
        return;
      }

      // Login
      await login(user_id, password);
      await navigate({ to: "/app" });
    } catch (err: any) {
      setError(err.message || "An unexpected error occurred. Please try again.");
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
                <div className="form-field">
                  <label htmlFor="user_id">User ID</label>
                  <input
                    id="user_id"
                    required
                    value={user_id}
                    onChange={(e) => setUserId(e.target.value)}
                    placeholder="user:bob or you@company.com"
                    autoComplete="username"
                  />
                </div>
                <div className="form-field">
                  <div className="flex justify-between">
                    <label htmlFor="password">Password</label>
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
                      : "Log in"}
                  <ArrowRight />
                </Button>
              </form>
              <p className="text-center text-xs text-muted-foreground mt-6">
                {mode === "login" ? "New to Who Broke It?" : "Already have an account?"}{" "}
                <Link className="text-primary" to={mode === "login" ? "/signup" : "/login"}>
                  {mode === "login" ? "Get started" : "Log in"}
                </Link>
              </p>
            </>
          )}
        </div>
      </main>
    </div>
  );
}
