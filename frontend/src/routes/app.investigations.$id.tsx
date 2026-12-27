import { createFileRoute } from "@tanstack/react-router";
import { WorkspacePage } from "@/components/product/workspace";
import { pageHead } from "@/components/product/common";
export const Route = createFileRoute("/app/investigations/$id")({
  head: ({ params }) =>
    pageHead(
      `Investigation ${params.id}`,
      "Chat through the evidence, upload files and generate synthetic test fixtures in Who Broke It.",
    ),
  component: Page,
});
function Page() {
  const { id } = Route.useParams();
  return <WorkspacePage id={id} />;
}
