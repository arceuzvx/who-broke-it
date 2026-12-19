import { createFileRoute } from "@tanstack/react-router";
import { ReportsPage } from "@/components/product/reports";
import { pageHead } from "@/components/product/common";
export const Route = createFileRoute("/app/reports")({
  validateSearch: (search: Record<string, unknown>): { id?: string } =>
    typeof search["id"] === "string" ? { id: search["id"] } : {},
  head: () =>
    pageHead(
      "Investigation reports",
      "Review evidence-backed reports with explicit uncertainty and traceable records.",
    ),
  component: Page,
});
function Page() {
  const { id } = Route.useSearch();
  return <ReportsPage selectedId={id} />;
}
