import { createFileRoute } from "@tanstack/react-router";
import { AuthPage } from "@/components/product/auth";
import { pageHead } from "@/components/product/common";
export const Route = createFileRoute("/forgot-password")({
  head: () => pageHead("Forgot Password", "Reset your Who Broke It account password."),
  component: Page,
});
function Page() {
  return <AuthPage mode="forgot" />;
}
