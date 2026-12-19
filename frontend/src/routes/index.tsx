import { createFileRoute } from "@tanstack/react-router";
import { Landing } from "@/components/product/public";
import { pageHead } from "@/components/product/common";
export const Route = createFileRoute("/")({
  head: () =>
    pageHead(
      "Evidence-first security investigations",
      "Your infrastructure has the evidence. Who Broke It connects the dots with traceable security investigations.",
    ),
  component: Landing,
});
