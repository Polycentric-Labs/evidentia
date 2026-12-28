"""Attach opt-in signatures to authorized MCP tool results.

Structured object results retain the existing signed payload contract.
Content-only results use the content blocks' wire field names. The signature
is additive metadata; content, structured data, error state, and other result
fields remain unchanged. It covers the structured content and not the text form
of the same result. Unsupported multi-round results and non-object structured
values pass through unsigned, and so does the error of a tool that raises. Every
result says in its metadata whether it was signed.
"""

from __future__ import annotations

import functools
import json
import os
from typing import TYPE_CHECKING, Any

from mcp.server.mcpserver import Context
from mcp.types import CallToolResult, InputRequiredResult, TextContent
from mcp.types.methods import serialize_server_result

from evidentia_mcp.signatures import (
    EVIDENCE_MCP_SIGN_OUTPUTS_ENV_VAR,
    _record_signing_failure,
    _resolve_signer_factory,
    sign_tool_output,
)

if TYPE_CHECKING:
    from evidentia_mcp.server import EvidentiaMCPServer, ToolDispatch

SIGNED_OUTPUT_META_KEY = "evidentia/signed-tool-output"
"""Result metadata key containing the SignedToolOutput envelope."""

SIGNATURE_STATUS_META_KEY = "evidentia/signature-status"
"""Result metadata key that says whether this answer was signed.

Present in every result while the operator asks for signatures: ``signed``,
``failed`` (the envelope says why, or the error text if there was no signer and
the answer is withheld) or ``not_covered`` (the error of a tool that raised, or a
kind of result that the envelope cannot carry). It is a notice and not a proof:
verify the signature.
"""


def _pass_unsigned(result: CallToolResult | InputRequiredResult) -> CallToolResult | InputRequiredResult:
    """Return a result that the envelope cannot carry, marked if signatures were asked for."""
    if not os.environ.get(EVIDENCE_MCP_SIGN_OUTPUTS_ENV_VAR):
        return result
    kept = {key: value for key, value in (result.meta or {}).items() if key != SIGNED_OUTPUT_META_KEY}
    return result.model_copy(update={"meta": {**kept, SIGNATURE_STATUS_META_KEY: "not_covered"}})


def mark_unwrapped(result: CallToolResult | InputRequiredResult) -> CallToolResult | InputRequiredResult:
    """Mark a result that never went through the wrapper below.

    The SDK builds one from the exception of a tool, after the wrapper has let it pass.
    """
    return result if SIGNATURE_STATUS_META_KEY in (result.meta or {}) else _pass_unsigned(result)


def wrap_signed_output(server: EvidentiaMCPServer) -> None:
    """Sign supported results after the inner authorization and tool dispatch.

    Install the scope wrapper first so denied calls never resolve or invoke a
    signer. Signing failures retain the existing nonfatal error envelope.
    Calling this function twice on one server raises RuntimeError.
    """
    if server._evidentia_signed_wrapped:
        raise RuntimeError("wrap_signed_output already wired on this server; call once per build_server invocation.")

    inner_call_tool: ToolDispatch = server._evidentia_dispatch

    @functools.wraps(inner_call_tool)
    async def signed_call_tool(
        name: str,
        arguments: dict[str, Any],
        context: Context[Any, Any] | None = None,
    ) -> CallToolResult | InputRequiredResult:
        result = await inner_call_tool(name, arguments, context)

        if isinstance(result, InputRequiredResult):
            return _pass_unsigned(result)
        structured = result.structured_content
        if structured is not None and not isinstance(structured, dict):
            # The existing signature envelope accepts object payloads only.
            # Signing display content would omit this structured value.
            return _pass_unsigned(result)

        try:
            signer = _resolve_signer_factory()
        except Exception as error:
            # Without a signer the answer is withheld, so there is nothing to put into an envelope.
            text = f"The answer is withheld, because it cannot be signed: {_record_signing_failure(error, name)}"
            return CallToolResult(
                content=[TextContent(text=text)], is_error=True, meta={SIGNATURE_STATUS_META_KEY: "failed"}
            )
        if signer is None:
            return result

        # Match SDK framing, including nested model aliases, optional fields,
        # nonfinite JSON values, and the negotiated protocol's metadata rules.
        wire_result = json.loads(result.model_dump_json(by_alias=True, exclude_none=True))
        if context is not None:
            try:
                protocol_version = context.request_context.protocol_version
            except ValueError:
                # A direct SDK call can supply a context without a request.
                pass
            else:
                wire_result = serialize_server_result("tools/call", protocol_version, wire_result)

        payload: dict[str, Any]
        if structured is not None:
            payload = wire_result["structuredContent"]
        else:
            # Restore standard content-model defaults after wire normalization
            # to preserve the existing envelope's explicit optional nulls.
            wire_content = CallToolResult.model_validate(wire_result).content
            payload = {"result": [block.model_dump(mode="json", by_alias=True) for block in wire_content]}

        envelope = sign_tool_output(payload, tool_name=name, signer=signer)
        metadata = {
            **(result.meta or {}),
            SIGNED_OUTPUT_META_KEY: envelope.model_dump(mode="json"),
            SIGNATURE_STATUS_META_KEY: "signed" if envelope.signature is not None else "failed",
        }
        return result.model_copy(update={"meta": metadata})

    server._evidentia_dispatch = signed_call_tool
    server._evidentia_signed_wrapped = True


__all__ = ["SIGNATURE_STATUS_META_KEY", "SIGNED_OUTPUT_META_KEY", "mark_unwrapped", "wrap_signed_output"]
