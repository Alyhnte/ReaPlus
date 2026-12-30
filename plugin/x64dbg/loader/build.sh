#!/bin/sh
# Builds both loader plugins with clang, lld-link and llvm-dlltool (LLVM) using
# MinGW-w64 headers. No C runtime is linked; imports are kernel32 and user32.
set -e
here=$(cd "$(dirname "$0")" && pwd)
out="$here/../prebuilt"
tmp="$here/.build"
rm -rf "$tmp"
mkdir -p "$tmp" "$out"
include=${MINGW_INCLUDE:-$(dirname "$(dirname "$(command -v gcc)")")/x86_64-w64-mingw32/include}

# name@stdcall-bytes
k32="CloseHandle@4 CreateFileW@28 CreateThread@24 FindClose@4 FindFirstFileW@8 FindNextFileW@8 GetEnvironmentVariableW@12 GetModuleFileNameW@12 GetProcAddress@8 LoadLibraryExW@12 WideCharToMultiByte@32 WriteFile@20 lstrcpynA@12 lstrcpynW@12 lstrlenA@4 lstrlenW@4"

{ echo "LIBRARY kernel32.dll"; echo EXPORTS; for s in $k32; do echo "${s%@*}"; done; } > "$tmp/kernel32-x64.def"
{ echo "LIBRARY kernel32.dll"; echo EXPORTS; for s in $k32; do echo "$s"; done; } > "$tmp/kernel32-x86.def"
{ echo "LIBRARY user32.dll"; echo EXPORTS; echo wsprintfA; } > "$tmp/user32.def"
llvm-dlltool -m i386:x86-64 -d "$tmp/kernel32-x64.def" -l "$tmp/kernel32-x64.lib"
llvm-dlltool -m i386 -k -d "$tmp/kernel32-x86.def" -l "$tmp/kernel32-x86.lib"
llvm-dlltool -m i386:x86-64 -d "$tmp/user32.def" -l "$tmp/user32-x64.lib"
llvm-dlltool -m i386 -d "$tmp/user32.def" -l "$tmp/user32-x86.lib"

build() {
  arch=$1; target=$2; machine=$3; ext=$4
  clang --target="$target" -c -O2 -ffreestanding -fno-stack-protector -mno-stack-arg-probe -fno-builtin \
    -isystem "$include" "$here/loader.c" -o "$tmp/loader-$arch.obj"
  lld-link -lldmingw -dll -nodefaultlib -entry:DllMain -machine:$machine -Brepro \
    -out:"$out/x64dbg_mcp_loader.$ext" -implib:"$tmp/loader-$arch.lib" \
    "$tmp/loader-$arch.obj" "$tmp/kernel32-$arch.lib" "$tmp/user32-$arch.lib"
}
build x64 x86_64-pc-windows-gnu x64 dp64
build x86 i686-pc-windows-gnu x86 dp32
rm -rf "$tmp"
ls -l "$out"
