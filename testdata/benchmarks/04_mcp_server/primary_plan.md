# Primary Implementation Plan — MCP Server

## Planned Architecture
- `ToolSpec`: holds tool name, required string parameter names, and `Handler(ctx, args) (any, error)`.
- `Dispatcher.Register(spec)`: registers tools under mutex guard.
- `Dispatcher.Call(ctx, req)`: checks tool existence (`-32601`), parses JSON args, invokes `spec.Handler(ctx, args)`, and returns JSON-RPC response.

## Verification Strategy
- Unit test registers an echo tool, dispatches `tools/call`, and checks returned result matches input text.
