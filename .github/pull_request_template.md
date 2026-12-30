# PR: [Title]

## Related Issues
- Closes #XX: [Issue title]

## Summary
[1-2 sentences describing what changed and why]

## Completed Tasks
- [ ] Task 1
- [ ] Task 2

## MCP Tools / Prompts / Resources Changed
- Tools:
- Prompts / Resources / Skills:

## Changed Files
| File | Change |
| --- | --- |
| `src/siphai_mcp/...` | Description |

## Test Results
```bash
uv run pytest tests/ -v
uv run ruff check .
uv run mypy src/
```
Paste relevant summary output here.

## Notes / Breaking Changes / Security Impact
- Breaking changes (schema, tool name, transport, env vars):
- Security / HITL impact (destructive tools, attribution, auth, query bounds):

## Review Checklist
- [ ] Adapter-only rule respected (domain logic lives in `siphai_core`)
- [ ] Tool descriptions, parameter schemas, and `ToolAnnotations` are accurate
- [ ] Tests, `ruff`, and `mypy` pass
- [ ] No secrets or `.env` files committed
