import { createFileRoute } from "@tanstack/react-router";
import { ConnectorsPage } from "@/components/product/connectors";
import { pageHead } from "@/components/product/common";
export const Route = createFileRoute("/app/connectors")({
  head: () => pageHead("Connectors", "Manage Who Broke It demonstration connectors."),
  component: ConnectorsPage,
});
