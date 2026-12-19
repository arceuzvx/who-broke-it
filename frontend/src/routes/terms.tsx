import { createFileRoute } from "@tanstack/react-router";
import { PublicPage } from "@/components/product/public";
import { pageHead } from "@/components/product/common";
export const Route = createFileRoute("/terms")({
  head: () => pageHead("Terms", "Who Broke It terms: evidence-first security investigations."),
  component: Page,
});
function Page() {
  return <PublicPage kind="terms" />;
}
