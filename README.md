# IDA MCP Extended

**Read, edit and verify an IDA Pro database from an MCP client.**

Inspect a function in Hex-Rays, check the assembly and record what you learn
in the IDB. You can define a structure one field at a time, apply it to a
function prototype and decompile again to see how the caller uses those fields.

Work in an open IDA window or run headless through IDAlib. Both use the same
19 tools for static analysis over a local Streamable HTTP connection.

[Quick start](#quick-start) · [Tool reference](#tool-reference) · [Analysis guide](ida_mcp_extended/skills/ida-mcp-static/SKILL.md) · [Reverse Cycles](https://github.com/rigmar/ReverseCycles)

## Quick start

You need Python 3.11 or newer and a licensed copy of IDA Pro. For pseudocode,
you also need a Hex-Rays decompiler for the target processor. Tested on
Windows with Python 3.13 and IDA Pro 9.4 SP1.

### 1. Install from source

With a virtual environment active, run these commands from the repository root.

```console
python -m pip install .
ida-mcp-extended --help
```

For **headless** work, install the `idapro` package supplied with IDA in
the same environment. If another interpreter already has it, pass its path
to the broker with `--headless-python`. To collect more field references,
[check your IDA profile](#field-references) before opening a database.

For an **existing IDA window**, the package must also be importable in that
window's IDAPython environment. See [GUI sessions](#gui-sessions).

### 2. Start the broker and connect a client

```console
ida-mcp-extended --workspace ./analysis
```

Keep the process running. Connect your MCP client to
`http://127.0.0.1:8765/mcp` using Streamable HTTP. For Codex, add this entry
to `config.toml` and open a session that loads the new configuration.

```toml
[mcp_servers.ida_mcp_extended]
url = "http://127.0.0.1:8765/mcp"
```

Keep the endpoint local and the workspace private. Clients can request edits
to databases accessible to the broker. Use a working copy and end any active
debugging session before starting static analysis.

### 3. Read one function

Try this prompt in your client. Substitute an absolute path on the IDA host.

> Open the working database at `<absolute path to a .i64 file>` through IDAlib.
> Summarize the image, list five functions and show me the pseudocode
> and outgoing calls of one small function. Include the session ID and function
> entry RVA in your reply. Leave the database open for review.

Use the returned session for subsequent requests. When finished, ask the
client to save and close the database.

<details>
<summary>Inspect the MCP calls behind this request</summary>

Replace `0x1000` with an entry RVA from the search results. The last call
is for when you have finished reviewing the function.

```text
database_open(source="idb", path="<absolute path to the working .i64>", backend="idalib")
image_overview(session="<session>")
object_search(session="<session>", kind="functions", limit=5)
function_read(session="<session>", function={"rva":"0x1000"})
references_find(session="<session>", function={"rva":"0x1000"})
database_close(session="<session>", changes="save")
```

</details>

### GUI sessions

To attach an existing window, run this in the IDA Python console. Use the
absolute path to the `gui` subdirectory of the broker workspace, or the
directory supplied to `--discovery`.

```python
from ida_mcp_extended.lifecycle.gui_adapter import start
start("<absolute path to the GUI registry>")
```

Ask the client to list sessions with `database_open(source="session")` and
select the window with `database_open(source="session", session="<session>")`.
Close GUI databases in IDA.

To launch a new window through the broker, start it with `--gui-executable`
pointing to the IDA executable and use `backend="gui"` in `database_open`.

## Tool reference

| Task | Tools | What you can do |
| --- | --- | --- |
| Manage a database | `database_open`, `database_save`, `database_close` | Open a binary or IDB, attach a GUI session, save a packed copy or close a headless session. |
| Find a starting point | `image_overview`, `object_search` | Inspect segments, imports and analysis problems. Find functions, strings, data and local types. |
| Inspect code and data | `function_read`, `location_read` | Switch between pseudocode, assembly, chunks and the stack frame. Inspect bytes, data items, operands and calls. |
| Follow references | `references_find` | Find callers, outgoing references, decoded calls and uses of types or fields. |
| Edit functions | `function_edit`, `local_edit` | Change prototypes, boundaries, chunks, frame members, comments and individual Hex-Rays locals. |
| Edit a location | `location_edit` | Set a global name or type, change a call-site signature, define code or data, or remove a definition. |
| Work with Local Types | `type_read`, `type_create`, `type_edit` | Inspect definitions, build structure templates with base classes, edit fields and declare enums, unions or typedefs. |
| Work with virtual tables | `vtable_create`, `vtable_edit` | Create a table for a class, edit slots and bind the table to addresses in the image. |
| Manage edits | `edit_batch`, `edit_undo`, `request_lookup` | Apply related steps, undo the latest group and look up a request after a lost reply. |

Two locals can share a register or stack slot. `function_read` gives you
the storage location and definition address of each. `local_edit` uses both
to select the variable and reports what fresh pseudocode shows.

The [static analysis guide](ida_mcp_extended/skills/ida-mcp-static/SKILL.md)
covers editor selection, locators, partial layouts and how to verify an edit.
You can give it to the agent as part of your instructions. Reverse Cycles
supplies it automatically when a participant starts.

## What happens when an edit fails?

`edit_batch` checks argument forms before executing the first step. During
execution it stops at the first failure. Earlier edits and part of the failed
step may remain. Inspect the reported changes and reread the affected objects
before retrying.

When IDA Undo is available, a batch can share one undo point. Pass the
original `occurrence_id` to `edit_undo` while that group is still on top.
If the reply was lost, check `request_lookup` first.

For headless databases, `changes="discard"` skips the packed save. Unpacked
components may retain edits. A worker that loses its broker waits 60 seconds
for reconnection, then attempts to save and close the working IDB.

## Field references

To let Hex-Rays add field references to the IDB during decompilation,
check the relevant user profile **before starting IDA**.

```console
ida-mcp-profile --ida-dir "<IDA installation>" --check
```

Run the command again without `--check` to enable `HO_COPY_XREFS_TO_IDB`
in the user configuration. Use `--ida-user` for a specific absolute profile
directory. Some field accesses may still have no recorded cross-reference.

## When to use Reverse Cycles

Use Extended directly when you want to steer the investigation yourself.
[Reverse Cycles](https://github.com/rigmar/ReverseCycles) adds separate analyst
and auditor contexts, resumable assignments and follow-up reviews when a
later edit affects previously accepted work.

## License

This project is **source available**. The Apache License, Version 2.0 applies
subject to the Commons Clause v1.0 condition. You can use the tools in your
own work, including internal business use. The restriction on selling the
software also covers paid products and services whose value comes entirely
or substantially from its functionality.

See [LICENSE](LICENSE) for the full terms and [NOTICE](NOTICE) for the
attribution and license condition. Third-party dependencies and IDA Pro
have their own terms.

If your team uses IDA MCP Extended, I'd love to hear about it. Public mentions
and links to this project are welcome and entirely voluntary.

## Acknowledgements

- Thank you to Duncan Ogilvie (mrexodia) and the contributors to
  [IDA Pro MCP](https://github.com/mrexodia/ida-pro-mcp), where this work began.
- Thank you to Willi Ballenthin for
  [ida-netnode](https://github.com/williballenthin/ida-netnode) and its
  approach to storing structured data in IDA databases.
