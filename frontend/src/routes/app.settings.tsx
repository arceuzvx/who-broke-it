import { createFileRoute } from "@tanstack/react-router";
import { SettingsPage } from "@/components/product/settings";
import { pageHead } from "@/components/product/common";
export const Route = createFileRoute("/app/settings")({
  head: () => pageHead("Settings", "Manage Who Broke It demonstration settings."),
  component: SettingsPage,
});
