import { createFileRoute } from "@tanstack/react-router";
import { PublicPage } from "@/components/product/public";
import { pageHead } from "@/components/product/common";
export const Route = createFileRoute("/privacy")({
  head: () => pageHead("Privacy", "Who Broke It privacy: evidence-first security investigations."),
  component: Page,
});
function Page() {
  return <PublicPage kind="privacy" />;
}
