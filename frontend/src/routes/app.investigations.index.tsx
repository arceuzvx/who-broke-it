import { createFileRoute } from "@tanstack/react-router";
import { InvestigationsPage } from "@/components/product/home";
import { pageHead } from "@/components/product/common";
export const Route = createFileRoute("/app/investigations/")({
  head: () =>
    pageHead(
      "Investigations",
      "Launch and manage evidence-backed security investigations in Who Broke It.",
    ),
  component: InvestigationsPage,
});
