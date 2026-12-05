import type { AssistantBlock, ChatMessage } from "@/features/agent/messages";
import { redactSecrets } from "../../../../../shared/contracts/secret-redaction";

function assistantAnswerText(message: ChatMessage): string {
  const fromBlocks = (message.blocks ?? [])
    .map((block: AssistantBlock) => (block.kind === "text" ? block.text : ""))
    .filter(Boolean)
    .join("\n\n")
    .trim();
  return fromBlocks || message.text.trim();
}

function exportedBody(message: ChatMessage): string {
  return redactSecrets(
    message.role === "user" ? message.text.trim() : assistantAnswerText(message),
  );
}

export function sessionToMarkdown(messages: ChatMessage[], title?: string): string {
  const lines: string[] = [];
  const heading = redactSecrets((title ?? "").trim());
  if (heading) lines.push(`# ${heading}`, "");
  for (const message of messages) {
    if (message.role === "system") continue;
    const body = exportedBody(message);
    if (!body) continue;
    lines.push(message.role === "user" ? "## You" : "## Assistant", "", body, "");
  }
  return `${lines.join("\n").trim()}\n`;
}

export function exportFilenameFromTitle(title: string | undefined): string {
  const base =
    redactSecrets(title ?? "")
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 60) || "chat";
  return `${base}.md`;
}
