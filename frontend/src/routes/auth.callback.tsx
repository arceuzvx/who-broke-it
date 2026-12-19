import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { Link } from "@tanstack/react-router";
import { CheckCircle2, XCircle, Loader2, ArrowRight } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Brand } from "@/components/product/common";
import { createClient } from "@/lib/supabase/client";
import { pageHead } from "@/components/product/common";

export const Route = createFileRoute("/auth/callback")({
  head: () => pageHead("Verifying", "Completing authentication."),
  component: AuthCallback,
});

function AuthCallback() {
  const navigate = useNavigate();
  const [status, setStatus] = useState<"loading" | "success" | "recovery" | "error">("loading");
  const [errorMessage, setErrorMessage] = useState("");

  useEffect(() => {
    async function handleCallback() {
      const supabase = createClient();
      const hash = window.location.hash;
      const params = new URLSearchParams(hash.replace("#", "?"));
      const searchParams = new URLSearchParams(window.location.search);

      // Check for error in URL parameters
      const urlError = searchParams.get("error_description") || params.get("error_description");
      if (urlError) {
        setErrorMessage(urlError);
        setStatus("error");
        return;
      }

      // For PKCE flow, exchange the auth code
      const code = searchParams.get("code");
      if (code) {
        const { error } = await supabase.auth.exchangeCodeForSession(code);
        if (error) {
          setErrorMessage(error.message);
          setStatus("error");
          return;
        }
      }

      // Determine the callback type from URL
      const type = searchParams.get("type") || params.get("type");

      if (type === "recovery") {
        setStatus("recovery");
        // Redirect to the password update screen
        await navigate({ to: "/reset-password" });
        return;
      }

      // For signup confirmation or other types, check the session
      const { data, error } = await supabase.auth.getUser();
      if (error || !data.user) {
        setErrorMessage("Could not verify your session. The link may have expired.");
        setStatus("error");
        return;
      }

      setStatus("success");
    }

    handleCallback();
  }, [navigate]);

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
          {status === "loading" && (
            <>
              <Loader2 size={30} className="text-primary mb-5 animate-spin" />
              <h1>Verifying your account</h1>
              <p>Please wait while we confirm your identity…</p>
            </>
          )}
          {status === "success" && (
            <>
              <CheckCircle2 size={30} className="text-success mb-5" />
              <h1>Email verified</h1>
              <p>Your email has been confirmed. You can now sign in to your workspace.</p>
              <Button className="w-full" onClick={() => navigate({ to: "/login" })}>
                Continue to log in <ArrowRight />
              </Button>
            </>
          )}
          {status === "error" && (
            <>
              <XCircle size={30} className="text-destructive mb-5" />
              <h1>Verification failed</h1>
              <p>
                {errorMessage || "The verification link may have expired or already been used."}
              </p>
              <div className="flex flex-col gap-2 w-full mt-2">
                <Button asChild className="w-full">
                  <Link to="/login">Back to log in</Link>
                </Button>
                <Button asChild variant="outline" className="w-full">
                  <Link to="/signup">Create a new account</Link>
                </Button>
              </div>
            </>
          )}
        </div>
      </main>
    </div>
  );
}
