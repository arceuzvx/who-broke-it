import { createFileRoute } from "@tanstack/react-router";
import { PublicPage } from "@/components/product/public";
import { pageHead } from "@/components/product/common";
export const Route = createFileRoute("/contact")({
  head: () => pageHead("Contact", "Who Broke It contact: evidence-first security investigations."),
  component: Page,
});
function Page() {
  return <PublicPage kind="contact" />;
}
