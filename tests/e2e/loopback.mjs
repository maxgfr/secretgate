// Deterministic model responses shared by the real CLI integration tests.
export const fake = "ghp_" + ["aB3dE6", "gH9jK2", "mN5pQ8", "sT1vW4", "yZ7bC0", "dF6hJ9"].join("");

export function anthropic(res, model, tool) {
  const content = tool ? [{ type: "tool_use", id: `tool_${Date.now()}`, name: tool.name, input: tool.args }] : [{ type: "text", text: "Audit complete." }];
  const message = {
    id: `msg_${Date.now()}`,
    type: "message",
    role: "assistant",
    model,
    content: [],
    stop_reason: null,
    stop_sequence: null,
    usage: { input_tokens: 10, output_tokens: 1 },
  };
  res.writeHead(200, { "content-type": "text/event-stream" });
  const emit = (type, payload) => res.write(`event: ${type}\ndata: ${JSON.stringify({ type, ...payload })}\n\n`);
  emit("message_start", { message });
  for (const [index, block] of content.entries()) {
    emit("content_block_start", { index, content_block: block.type === "tool_use" ? { ...block, input: {} } : { type: "text", text: "" } });
    emit("content_block_delta", {
      index,
      delta: block.type === "tool_use" ? { type: "input_json_delta", partial_json: JSON.stringify(block.input) } : { type: "text_delta", text: block.text },
    });
    emit("content_block_stop", { index });
  }
  emit("message_delta", { delta: { stop_reason: tool ? "tool_use" : "end_turn", stop_sequence: null }, usage: { output_tokens: 10 } });
  emit("message_stop", {});
  res.end();
}

export function responses(res, model, tool) {
  const id = `resp_${Date.now()}`;
  const output = tool
    ? [
        {
          type: tool.custom ? "custom_tool_call" : "function_call",
          id: "fc_" + id,
          call_id: "call_" + id,
          name: tool.name,
          ...(tool.custom ? { input: tool.args } : { arguments: JSON.stringify(tool.args) }),
          ...(tool.namespace ? { namespace: tool.namespace } : {}),
          status: "completed",
        },
      ]
    : [
        {
          type: "message",
          id: "msg_" + id,
          role: "assistant",
          content: [{ type: "output_text", text: "Audit complete.", annotations: [] }],
          status: "completed",
        },
      ];
  const response = {
    id,
    object: "response",
    created_at: Math.floor(Date.now() / 1000),
    model,
    status: "completed",
    output,
    usage: { input_tokens: 10, output_tokens: 10, total_tokens: 20 },
  };
  res.writeHead(200, { "content-type": "text/event-stream" });
  let sequence_number = 0;
  const emit = (type, payload) => res.write(`event: ${type}\ndata: ${JSON.stringify({ type, sequence_number: sequence_number++, ...payload })}\n\n`);
  emit("response.created", { response: { ...response, status: "in_progress", output: [] } });
  for (const [output_index, item] of output.entries()) {
    emit("response.output_item.added", { output_index, item });
    emit("response.output_item.done", { output_index, item });
  }
  emit("response.completed", { response });
  res.end();
}
