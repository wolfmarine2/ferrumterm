# Contributing to FerrumTerm

Thank you for your interest in contributing to **FerrumTerm**!

## Development Setup

1. Install Rust (`rustup`) on Windows 10/11 x64 (`x86_64-pc-windows-gnu` with MinGW-w64 or `x86_64-pc-windows-msvc`).
2. Clone the repository and run the full test suite:
   ```bat
   cargo test --workspace
   ```
3. Launch the native desktop app in development mode:
   ```bat
   scripts\run-dev.cmd
   ```
4. Build an optimized standalone release binary (`release\FerrumTerm.exe`):
   ```bat
   scripts\build-release.cmd
   ```

## Guidelines

- Keep the project **100% pure Rust & native** (no Electron, WebView2, or Node.js dependencies).
- Never commit secrets, `.db` vault files, `.exe` binaries, or private keys.
- Ensure `cargo test --workspace` passes with zero warnings before opening a Pull Request.
- Add unit tests for new protocol parsers, proxy handlers, or vault operations.
