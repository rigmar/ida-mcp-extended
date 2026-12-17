# IDA MCP Extended

IDA MCP Extended gives Model Context Protocol clients access to static analysis
in IDA Pro. A local broker connects clients to IDA's graphical interface or
opens databases through IDAlib.

An analyst can read pseudocode, inspect cross-references, and apply names,
types, and comments directly to the database. A batch groups related edits
under one IDA undo point when available. If a step fails, check the reported
changes before retrying.

[Reverse Cycles](https://github.com/rigmar/ReverseCycles) adds a workflow for
analysis, independent review, and reassessment. Extended also runs on its own.

## Get started

Use Python 3.11 or newer and a licensed installation of IDA Pro. For pseudocode,
install the Hex-Rays decompiler for the target processor. The reference setup is
Windows, Python 3.13 and IDA Pro 9.4 SP1. IDA and IDAlib are distributed by
Hex-Rays separately.

Install the wheel in a virtual environment. From a source checkout, use
`python -m pip install .` instead.

```console
python -m pip install ./ida_mcp_extended-0.1.0-py3-none-any.whl
ida-mcp-extended --workspace ./analysis
```

Connect your MCP client to `http://127.0.0.1:8765/mcp` using Streamable HTTP.
Keep the endpoint local and the workspace private. Clients can request changes
to databases accessible to the broker. Use a working copy of the IDB.

### Headless sessions

Install the `idapro` package supplied with IDA in the environment that runs the
worker. By default this is the broker's own interpreter. To use a separate
IDA-enabled interpreter, supply its path with `--headless-python`.

A first session might look like this. Replace the path with an absolute path
on the IDA host and use the session returned by `database_open` in each call.

```text
database_open(source="idb", path="<absolute path to the working .i64>", backend="idalib")
function_read(session="<session>", function={"rva":"0x1000"})
references_find(session="<session>", function={"rva":"0x1000"})
database_close(session="<session>", changes="save")
```

The last call saves the working database. Use `changes="discard"` to close
without packing changes. Unpacked components may remain. An abandoned worker
attempts to save and close after 60 seconds without its broker.

### GUI sessions

To start IDA through the broker, supply `--gui-executable` and select
`backend="gui"` when opening a file. To attach an existing IDA window, make the
package importable in IDAPython and run this in the IDA console with the
absolute path to the broker's `gui` subdirectory (or its `--discovery` directory).

```python
from ida_mcp_extended.lifecycle.gui_adapter import start
start("<absolute path to the GUI registry>")
```

List registered sessions with `database_open(source="session")` and select
one with `database_open(source="session", session="<session>")`.
Close GUI databases in IDA. End a debugging session before static analysis.

### Field references

Before launching IDA, check the profile used for analysis.

```console
ida-mcp-profile --ida-dir "<IDA installation>" --check
```

To enable `HO_COPY_XREFS_TO_IDB`, run the command again without `--check`.
This writes the user configuration. Use `--ida-user` to specify an absolute
profile directory. Hex-Rays can then annotate operands during decompilation.
Field cross-references can still be incomplete.

See the [static analysis guide](src/ida_mcp_extended/skills/ida-mcp-static/SKILL.md)
for choosing editors, reading locators and checking a partial batch.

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
