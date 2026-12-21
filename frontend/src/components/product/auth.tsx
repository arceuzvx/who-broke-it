import { useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import { ArrowRight, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Brand } from "./common";
import { useProduct } from "./store";

export function AuthPage({ mode }: { mode: "login" | "signup" }) {
  const navigate = useNavigate();
  const { login, signup } = useProduct();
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
        await signup(user_id, password);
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
    <div className="min-h-screen flex">
      {/* Left side - Brand */}
      <div className="hidden lg:flex lg:w-1/2 bg-gradient-to-br from-primary/10 to-primary/5 flex-col justify-between p-12">
        <div>
          <Brand size="large" />
        </div>
        <div className="space-y-6">
          <h1 className="text-4xl font-bold tracking-tight">
            Evidence-First Security Investigations
          </h1>
          <p className="text-lg text-muted-foreground max-w-md">
            Deterministic verification before LLM interpretation. Every claim traced to original
            evidence with cryptographic hashes.
          </p>
          <div className="flex gap-4 pt-4">
            <div className="flex items-center gap-2 text-sm text-muted-foreground">
              <ShieldCheck className="h-4 w-4" />
              <span>JWT Authentication</span>
            </div>
            <div className="flex items-center gap-2 text-sm text-muted-foreground">
              <ShieldCheck className="h-4 w-4" />
              <span>SHA-256 Evidence</span>
            </div>
          </div>
        </div>
        <div className="text-xs text-muted-foreground">
          © 2024 Who Broke It. Built for security teams who need defensible conclusions.
        </div>
      </div>

      {/* Right side - Form */}
      <div className="flex-1 flex items-center justify-center p-8">
        <div className="w-full max-w-md space-y-8">
          <div className="text-center lg:text-left">
            <Brand size="small" className="lg:hidden mb-6" />
            <h2 className="text-2xl font-semibold tracking-tight">
              {mode === "login" ? "Welcome back" : "Create your account"}
            </h2>
            <p className="text-sm text-muted-foreground mt-2">
              {mode === "login"
                ? "Enter your credentials to access your investigations"
                : "Get started with evidence-first investigations"}
            </p>
          </div>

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

          {/* Demo credentials hint */}
          <div className="mt-8 p-4 bg-muted rounded-lg">
            <p className="text-xs font-medium text-muted-foreground mb-2">Demo credentials:</p>
            <code className="text-xs bg-background px-2 py-1 rounded block mb-1">
              User ID: user:demo
            </code>
            <code className="text-xs bg-background px-2 py-1 rounded">
              Password: demo1234
            </code>
          </div>
        </div>
      </div>
    </div>
  );
}
