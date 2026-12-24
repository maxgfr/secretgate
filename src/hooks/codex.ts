import { type HookResult, handleClaudeCode } from "./claude-code.js";

// Codex CLI speaks the same hook protocol family as Claude Code (stdin JSON,
// decision/hookSpecificOutput on stdout), so prompt handling and tool-input
// handling are shared. Codex does not apply PostToolUse output-rewrite fields,
// but a `decision: "block"` rejects the original result and replaces the
// model-visible result with `reason` — a replacement, not a stop: the agent
// goes on with the redacted output. We therefore reuse the Claude scanner,
// then adapt its redacted updatedToolOutput into that block-and-replace shape.
export async function handleCodex(event: string, rawStdin: string): Promise<HookResult> {
  // `notices: false`: no "secretgate is DISABLED" banner on every prompt.
  // Codex also rejects the Claude-only suppressOriginalPrompt field.
  // Stop answers with empty stdout: Codex validates hook output strictly.
  const r = await handleClaudeCode(event, rawStdin, {
    codex: true,
    notices: false,
    blockFallback: true,
    suppressOriginalPrompt: false,
    autoResendMultiline: true,
  });
  if (!r.stdout.trim()) return r;
  const output = JSON.parse(r.stdout) as Record<string, any>;
  // Codex versions before it took systemMessage reject an answer that holds
  // one, and the masking with it: the warnings Claude Code shows the user stay
  // silent here (what secretgate masks or withholds still is).
  delete output.systemMessage;
  if (event === "pre-tool-use") {
    if (output.hookSpecificOutput?.updatedInput !== undefined) {
      // Codex requires allow with rewritten arguments; its own tool approvals
      // remain enforced separately. Claude supports decision-free updatedInput.
      output.hookSpecificOutput.permissionDecision = "allow";
      return { ...r, stdout: JSON.stringify(output) };
    }
    if (output.hookSpecificOutput?.permissionDecision === "deny") return { ...r, stdout: JSON.stringify(output) };
    // The "{}" abstain is a Claude-Code-only workaround (claude-code#77782);
    // Codex keeps its silent empty-stdout abstain. A notice goes alone, never
    // with a rewritten input: a Codex too old to take it only drops the notice.
    return { stdout: r.notice ? JSON.stringify({ systemMessage: r.notice }) : "", exit: r.exit };
  }
  if (event === "post-tool-use") {
    const replacement = output.hookSpecificOutput?.updatedToolOutput;
    if (replacement === undefined) return { stdout: "", exit: r.exit };
    // A shell result reads best as the text the command printed, not a JSON
    // envelope. An MCP tool's own `stdout` field is one of its fields: it all stays.
    const shell = isMcpTool(rawStdin) ? null : (replacement as { stdout?: unknown; stderr?: unknown } | null);
    const text =
      typeof replacement === "string"
        ? replacement
        : shell && typeof shell === "object" && typeof shell.stdout === "string"
          ? `${shell.stdout}${typeof shell.stderr === "string" && shell.stderr ? `\n[stderr]\n${shell.stderr}` : ""}`
          : JSON.stringify(replacement);
    return {
      stdout: JSON.stringify({
        decision: "block",
        reason: `secretgate replaced the original tool result with this locally redacted output:\n\n${text}`,
      }),
      exit: 0,
    };
  }
  return Object.keys(output).length > 0 ? { ...r, stdout: JSON.stringify(output) } : { stdout: "", exit: r.exit };
}

function isMcpTool(rawStdin: string): boolean {
  try {
    const name = (JSON.parse(rawStdin) as { tool_name?: unknown }).tool_name;
    return typeof name === "string" && name.startsWith("mcp__");
  } catch {
    return false;
  }
}
