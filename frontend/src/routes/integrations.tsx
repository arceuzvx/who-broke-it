import { createFileRoute } from "@tanstack/react-router";
import { PublicPage } from "@/components/product/public";
import { pageHead } from "@/components/product/common";
export const Route = createFileRoute("/integrations")({
  head: () =>
    pageHead("Integrations", "Who Broke It integrations: evidence-first security investigations."),
  component: Page,
});
function Page() {
  return <PublicPage kind="integrations" />;
}
