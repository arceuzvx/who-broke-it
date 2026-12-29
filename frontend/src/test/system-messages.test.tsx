/**
 * System (session-local) transcript notes: notify() appends role "system"
 * messages without touching the backend, while user/assistant messaging
 * keeps its existing shape.
 */

import { act, render } from "@testing-library/react";
import { describe, expect, it, vi, beforeEach } from "vitest";

const api = vi.hoisted(() => ({
  getCases: vi.fn(async () => []),
  sendChatMessage: vi.fn(async () => ({ response: "all quiet", citations: ["EV-1"] })),
  getEvidence: vi.fn(async () => []),
}));

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return { ...actual, ...api };
});

import { ProductProvider, useProduct, type Store } from "@/components/product/store";

function Probe({ onReady }: { onReady: (store: Store) => void }) {
  onReady(useProduct());
  return null;
}

function renderStore() {
  let latest: Store | null = null;
  render(
    <ProductProvider>
      <Probe
        onReady={(store) => {
          latest = store;
        }}
      />
    </ProductProvider>,
  );
  return () => latest as Store;
}

describe("conversation system notes", () => {
  beforeEach(() => {
    api.getCases.mockClear();
    api.sendChatMessage.mockClear();
  });

  it("notify() appends a session-local system message", () => {
    const get = renderStore();
    act(() => get().notify("7", "Case #7 · demo — transcript opened"));
    const convo = get().conversations["7"] ?? [];
    expect(convo).toHaveLength(1);
    expect(convo[0]?.role).toBe("system");
    expect(convo[0]?.text).toContain("transcript opened");
  });

  it("notify() appends to an existing conversation without altering user/assistant rows", async () => {
    const get = renderStore();
    await act(async () => {
      await get().message("9", "what happened?");
    });
    act(() => get().notify("9", "Evidence uploaded: cloud.json · sha256 abc123456789…"));
    const convo = get().conversations["9"] ?? [];
    expect(convo.map((m) => m.role)).toEqual(["user", "assistant", "system"]);
    expect(api.sendChatMessage).toHaveBeenCalledWith("9", "what happened?");
    expect(convo[1]?.citations).toEqual(["EV-1"]);
    expect(convo[2]?.text).toContain("sha256");
  });

  it("system notes are scoped per case", () => {
    const get = renderStore();
    act(() => {
      get().notify("1", "one");
      get().notify("2", "two");
    });
    expect(get().conversations["1"]).toHaveLength(1);
    expect(get().conversations["2"]).toHaveLength(1);
  });
});
