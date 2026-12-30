# x64dbg bridge

All sources in this directory are part of ReaPlus (same licence as the
package). Nothing from x64dbg is redistributed: the plugin binds at run time to
the debugger's own `x64bridge.dll` / `x64dbg.dll` (GPLv3, https://github.com/x64dbg/x64dbg)
and to a CPython 3.10+ `python3XX.dll` that the user already has.

## Rebuilding the loader

`sh loader/build.sh` (LLVM `clang`, `lld-link`, `llvm-dlltool`; MinGW-w64
headers, found next to `gcc` or set `MINGW_INCLUDE`). It writes
`prebuilt/x64dbg_mcp_loader.dp64` and `.dp32`.

## Troubleshooting

The plugin and bridge log to `plugins/mcp_loader_debug.log` of the debugger.
