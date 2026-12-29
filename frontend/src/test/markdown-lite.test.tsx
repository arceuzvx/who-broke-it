/**
 * Markdown-lite renderer: Discord/Slack-style notation becomes styled text,
 * and nothing is ever injected as raw HTML (XSS surface stays closed).
 */

import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { MarkdownLite } from "@/components/product/markdown-lite";

function html(text: string): string {
  const { container } = render(<MarkdownLite text={text} />);
  return container.innerHTML;
}

describe("MarkdownLite", () => {
  it("renders **bold**", () => {
    expect(html("a **bold** b")).toContain("<strong>bold</strong>");
  });

  it("renders *italic* and _italic_", () => {
    expect(html("*it*")).toContain("<em>it</em>");
    expect(html("_it_")).toContain("<em>it</em>");
  });

  it("renders __underline__ and ~~strike~~", () => {
    expect(html("__u__")).toContain("<u>u</u>");
    expect(html("~~s~~")).toContain("<s>s</s>");
  });

  it("renders ***bold italic*** nested", () => {
    const out = html("***bi***");
    expect(out).toContain("<strong>");
    expect(out).toContain("<em>");
  });

  it("renders `inline code` verbatim", () => {
    expect(html("`a **b** c`")).toContain("<code>a **b** c</code>");
  });

  it("renders ``` code blocks ``` without parsing notation inside", () => {
    const out = html("before ```\n**not bold**\n``` after");
    expect(out).toContain("<pre>");
    expect(out).toContain("**not bold**");
    expect(out).not.toContain("<strong>not bold</strong>");
  });

  it("escapes injected HTML (no script execution path)", () => {
    const out = html("<img src=x onerror=alert(1)> **b**");
    expect(out).not.toContain("<img");
    expect(out).toContain("<strong>b</strong>");
  });

  it("leaves plain text untouched", () => {
    expect(html("just text with 2 * 3")).toContain("just text with 2 * 3");
  });
});
