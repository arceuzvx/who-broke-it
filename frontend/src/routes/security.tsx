import { createFileRoute } from "@tanstack/react-router";
import { PublicPage } from "@/components/product/public";
import { pageHead } from "@/components/product/common";
export const Route = createFileRoute("/security")({
  head: () =>
    pageHead("Security", "Who Broke It security: evidence-first security investigations."),
  component: Page,
});
function Page() {
  return <PublicPage kind="security" />;
}
