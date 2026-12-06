@echo off
cd /d "%~dp0.."
echo Starting FerrumTerm (100%% Pure-Rust Native Development Mode)...
cargo run -p ferrumterm-app
