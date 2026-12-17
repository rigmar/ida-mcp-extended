---
name: ida-mcp-static
description: Analyze functions and annotate IDA databases through IDA MCP Extended or Reverse Cycles. Use for prototypes, locals, data layout, structures, virtual calls and checking the resulting pseudocode.
---

# Static analysis in IDA

Start with the available pseudocode. Identify inputs, outputs and side effects.
When a detail is uncertain, inspect the instructions, call sites or the object's
path from construction to use. Matching offsets alone cannot establish identity.
A missing field cross-reference does not rule out an access.

If your role permits edits, record established facts in the IDB as you work.
Apply a type to test a hypothesis, then reread the entire expression. Check
writes, reads, calls, results and adjacent values. Reconsider the hypothesis if
these disagree.

Copy a coordinate as a single object, either `{"rva":"0x1030"}` or
`{"native_ea":"0x401030"}`. For function and local edits use the exact function
name or `entry`. Use `address` for global data. In a shared tail, pass the
chosen function's entry coordinate as `owner`.

In `references_find`, choose exactly one of `from`, `to` and `function`.
A coordinate in `from` or `to` selects one address. Compare these requests.

- `{"from":{"function":{"rva":"0x1030"}}}` lists all outgoing references from a function.
- `{"to":{"data":{"rva":"0x2008"}}}` finds references to a whole data item by its head.
- `{"function":{"rva":"0x1030"}}` lists the decoded call instructions in the function.

## Where to record a finding

- **Function.** Rename with `function_edit.name`. To edit arguments or the return type,
  supply a complete `prototype` such as `unsigned int(unsigned int count)`. Arguments
  have no local locators. Reread the function after changing its prototype.
  A pseudocode comment takes a separate step with `function`, `pseudocode_line` and `comment`.
- **Local.** Find the name with `function_read(view="locators", locators="locals")`.
  Copy `location` and `defea` from the same row into `local_edit.local`. Put the new
  `name`, `type` or both alongside `function` and `local`. A return-value local can
  only be renamed. Edit physical stack members through `function_edit.frame`.
- **Global.** In `location_read(kind="data")` distinguish the saved type from the
  listing layout. Naming and typing take separate `location_edit` steps with
  `action="set_name"` and `action="set_type"`. Use `make_data` for layout.
- **Structure.** Look for existing Local Types using `object_search` and `type_read`.
  Name matching is case-sensitive. The last access gives a lower bound on size.
  When size and alignment are established, `type_create` with `kind="struct"` creates
  a template. Refine `type_edit.fields` by byte offset and keep unknown slots.
  Use `reset=true` separately to reset a field. Review the losses in `conflicts`.
  For the third field edit set `fields[2].force`. Top-level `force` covers shrinking.
- **Array.** A record's size and the table's bounds are separate facts. You can define
  the record before knowing the count. Check bounds and existing data before setting
  the kind, type name and `count` in `layout`. Verify field accesses in the consumer.
- **Call.** Inspect the signature with `location_read(kind="call")`. Apply a local
  prototype using `location_edit` with `action="set_call_type"`.
- **Virtual table.** In `vtable_create`, specify the existing class in `object` and
  supply either the first method cell address or an anonymous declaration, for example
  `{"object":"Reader","declaration":"struct { int (__thiscall *read)(Reader *self); };"}`.
  Owner and object offset determine the table name. In `vtable_edit` slot offsets are
  measured from the start of the table.

## Applying edits

In Extended, pass `session` on the direct tool or once in `edit_batch(session, steps)`.
In Cycles, the host selects the session. Use `cycle_apply(reason, steps)`.
Each step has a `tool` and its `arguments`, for example

```json
{"tool":"type_edit","arguments":{"name":"Entry","fields":[{"offset":8,"name":"length","type":"unsigned int"}]}}
```

For rejection before execution, correct the request. After a partial batch inspect
the failed step too. If the result of a write is unknown, stop without retrying.

Before handoff, compare the current IDB to your findings. Are established roles
visible for arguments, used locals, globals, fields and calls? Keep a suitable
base type. Use comments for rationale and open questions. If a fact appears
only in prose, check whether a name, type or data layout could express it.
