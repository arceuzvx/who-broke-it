import { createFileRoute } from "@tanstack/react-router";
import { AuthPage } from "@/components/product/auth";
import { pageHead } from "@/components/product/common";
export const Route = createFileRoute("/verify-email")({
  head: () => pageHead("Verify Email", "Check your email to verify your Who Broke It account."),
  component: Page,
});
function Page() {
  return <AuthPage mode="verify" />;
}
