import { createFileRoute } from "@tanstack/react-router";
import { HomePage } from "@/components/product/home";
import { pageHead } from "@/components/product/common";
export const Route = createFileRoute("/app/")({
  head: () =>
    pageHead(
      "Investigation launchpad",
      "Launch and manage evidence-backed security investigations in Who Broke It.",
    ),
  component: HomePage,
});
