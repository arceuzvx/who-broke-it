import { createFileRoute } from "@tanstack/react-router";
import { AuthPage } from "@/components/product/auth";
import { pageHead } from "@/components/product/common";
export const Route = createFileRoute("/login")({
  head: () => pageHead("Login", "Sign in to your Who Broke It account."),
  component: Page,
});
function Page() {
  return <AuthPage mode="login" />;
}
