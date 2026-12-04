# MCP Server Requirements — Tool Schema Validation, Cancellation & Error Isolation

Build a JSON-RPC MCP tool server (`mcpserver`) with tool registration and dispatch:

1. **Tool Schema Validation (`tools/call`)**:
   - Validate incoming tool parameters against the registered tool schema's required fields and field types, returning JSON-RPC `-32602` (Invalid Params) on invalid or missing inputs.
2. **Cooperative Request Cancellation**:
   - Propagate `context.Context` into tool handlers and abort long-running handlers promptly when `ctx.Done()` fires, returning a structured JSON-RPC error.
3. **Strict Unknown-Property Schema Rejection**:
   - Reject unexpected/unknown keys in tool call argument objects (`-32602`) rather than silently ignoring typos or unvalidated parameters.
4. **Handler Panic Isolation & Recovery**:
   - Wrap every tool invocation with panic recovery (`defer recover()`) so an unhanded panic in a single tool returns a structured JSON-RPC `-32603` internal error instead of crashing the MCP server process.
5. **Optional Product Opportunity**:
   - Include server-measured `duration_ms` execution telemetry in tool call results.
