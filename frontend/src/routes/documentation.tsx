import { createFileRoute } from "@tanstack/react-router";
import { PublicPage } from "@/components/product/public";
import { pageHead } from "@/components/product/common";
export const Route = createFileRoute("/documentation")({
  head: () =>
    pageHead(
      "Documentation",
      "Who Broke It documentation: evidence-first security investigations.",
    ),
  component: Page,
});
function Page() {
  return <PublicPage kind="documentation" />;
}
