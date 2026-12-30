# Source before every release build, from the repository root:  . scripts/release-env.sh
# Keeps this computer's account and folder names out of the published programs and browser modules.
# Check after the build:  python3 scripts/check-no-local-paths.py <folder or files>
_vey_win() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
# the last matching rule wins, so the general one comes first. The folder above the repository is mapped
# too: build output often sits there, and generated code puts that path into the program.
_vey_flags="--remap-path-prefix=$(_vey_win "$HOME")=home --remap-path-prefix=$(_vey_win "${CARGO_HOME:-$HOME/.cargo}")=cargo --remap-path-prefix=$(_vey_win "$(dirname "$(pwd)")")=work --remap-path-prefix=$(_vey_win "$(pwd)")=veylon"
# per target, so that .cargo/config.toml flags (Windows stack size) are kept
for _vey_t in X86_64_PC_WINDOWS_GNU X86_64_PC_WINDOWS_MSVC X86_64_UNKNOWN_LINUX_GNU X86_64_UNKNOWN_LINUX_MUSL \
  AARCH64_UNKNOWN_LINUX_GNU AARCH64_UNKNOWN_LINUX_MUSL X86_64_APPLE_DARWIN AARCH64_APPLE_DARWIN WASM32_UNKNOWN_UNKNOWN; do
  export "CARGO_TARGET_${_vey_t}_RUSTFLAGS=$_vey_flags"
done
unset _vey_t _vey_flags
