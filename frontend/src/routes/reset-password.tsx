import { createFileRoute, useNavigate, Link } from "@tanstack/react-router";
import { useState, useEffect } from "react";
import { ArrowRight, CheckCircle2, XCircle, KeyRound } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Brand } from "@/components/product/common";
import { pageHead } from "@/components/product/common";
import { createClient } from "@/lib/supabase/client";

export const Route = createFileRoute("/reset-password")({
  head: () => pageHead("Reset Password", "Set a new password for your Who Broke It account."),
  component: ResetPasswordPage,
});

function ResetPasswordPage() {
  const navigate = useNavigate();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);
  const [sessionValid, setSessionValid] = useState<boolean | null>(null);

  useEffect(() => {
    async function checkSession() {
      const supabase = createClient();
      const { data } = await supabase.auth.getSession();
      setSessionValid(!!data.session);
    }
    checkSession();
  }, []);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError("");

    if (password !== confirm) {
      setError("Passwords do not match.");
      return;
    }
    if (password.length < 8) {
      setError("Password must be at least 8 characters.");
      return;
    }

    setBusy(true);
    try {
      const supabase = createClient();
      const { error: updateError } = await supabase.auth.updateUser({ password });
      if (updateError) {
        setError(updateError.message);
        return;
      }
      setDone(true);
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
        <span className="text-subtle text-[10px]">© 2026 Who Broke It</span>
      </aside>
      <main className="auth-form-wrap">
        <div className="auth-form">
          {sessionValid === false ? (
            <>
              <XCircle size={30} className="text-destructive mb-5" />
              <h1>Recovery link expired</h1>
              <p>
                This password reset session is no longer valid. Please request a new reset link.
              </p>
              <Button asChild className="w-full">
                <Link to="/forgot-password">Request new link</Link>
              </Button>
            </>
          ) : done ? (
            <>
              <CheckCircle2 size={30} className="text-success mb-5" />
              <h1>Password updated</h1>
              <p>Your password has been changed. You can now sign in with your new password.</p>
              <Button className="w-full" onClick={() => navigate({ to: "/login" })}>
                Continue to log in <ArrowRight />
              </Button>
            </>
          ) : (
            <>
              <KeyRound size={30} className="text-primary mb-5" />
              <h1>Set a new password</h1>
              <p>Choose a strong password for your account.</p>
              <form onSubmit={submit}>
                <div className="form-field">
                  <label htmlFor="password">New password</label>
                  <input
                    id="password"
                    required
                    minLength={8}
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="At least 8 characters"
                    autoComplete="new-password"
                  />
                </div>
                <div className="form-field">
                  <label htmlFor="confirm">Confirm password</label>
                  <input
                    id="confirm"
                    required
                    minLength={8}
                    type="password"
                    value={confirm}
                    onChange={(e) => setConfirm(e.target.value)}
                    placeholder="Repeat your new password"
                    autoComplete="new-password"
                  />
                </div>
                {error && (
                  <p role="alert" className="text-destructive text-xs mb-4">
                    {error}
                  </p>
                )}
                <Button type="submit" className="w-full" disabled={busy || sessionValid === null}>
                  {busy ? "Updating…" : "Update password"} <ArrowRight />
                </Button>
              </form>
            </>
          )}
        </div>
      </main>
    </div>
  );
}
