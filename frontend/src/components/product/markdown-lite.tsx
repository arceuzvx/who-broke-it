/**
 * Markdown-lite renderer for chat messages.
 *
 * Supports the notation people already use in Discord/Slack/Teams:
 *   **bold**, *italic* / _italic_, ***bold italic***, __underline__,
 *   ~~strikethrough~~, `inline code`, ```code blocks```.
 *
 * Deterministic client-side rendering of TEXT the user typed or the
 * assistant returned — no HTML injection path (React escapes by default;
 * we build elements, never dangerouslySetInnerHTML).
 */

import { type ReactNode } from "react";

/** Inline pass: returns spans for one line's inline notation. */
function renderInline(text: string, keyPrefix: string): ReactNode[] {
  const out: ReactNode[] = [];
  // Ordered most-specific-first: bold-italic, bold, underline, italic,
  // strike, code. Code is matched first so its contents are never parsed.
  const pattern =
    /(`[^`\n]+`)|(\*\*\*[^*\n]+\*\*\*)|(\*\*[^*\n]+\*\*)|(__[^_\n]+__)|(\*[^*\n]+\*)|(_[^_\n]+_)|(~~[^~\n]+~~)/g;
  let last = 0;
  let match: RegExpExecArray | null;
  let i = 0;
  while ((match = pattern.exec(text)) !== null) {
    if (match.index > last) out.push(text.slice(last, match.index));
    const token = match[0];
    const key = `${keyPrefix}-${i++}`;
    if (token.startsWith("`")) {
      out.push(<code key={key}>{token.slice(1, -1)}</code>);
    } else if (token.startsWith("***")) {
      out.push(
        <strong key={key}>
          <em>{token.slice(3, -3)}</em>
        </strong>,
      );
    } else if (token.startsWith("**")) {
      out.push(<strong key={key}>{token.slice(2, -2)}</strong>);
    } else if (token.startsWith("__")) {
      out.push(<u key={key}>{token.slice(2, -2)}</u>);
    } else if (token.startsWith("~~")) {
      out.push(<s key={key}>{token.slice(2, -2)}</s>);
    } else {
      // *italic* or _italic_
      out.push(<em key={key}>{token.slice(1, -1)}</em>);
    }
    last = match.index + token.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

export function MarkdownLite({ text }: { text: string }) {
  // Split fenced code blocks first so their content renders verbatim.
  const blocks = text.split(/```(?:\w*\n)?([\s\S]*?)```/g);
  const nodes: ReactNode[] = [];
  for (let b = 0; b < blocks.length; b++) {
    const block = blocks[b] ?? "";
    if (b % 2 === 1) {
      nodes.push(
        <pre key={`block-${b}`}>
          <code>{block.replace(/\n$/, "")}</code>
        </pre>,
      );
      continue;
    }
    const lines = block.split("\n");
    lines.forEach((line, li) => {
      nodes.push(
        <span key={`line-${b}-${li}`} className="md-line">
          {renderInline(line, `l-${b}-${li}`)}
          {li < lines.length - 1 ? <br /> : null}
        </span>,
      );
    });
  }
  return <span className="md-lite">{nodes}</span>;
}
