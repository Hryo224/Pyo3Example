#!/bin/bash

set -e

VENV_DIR=".venv"

# Check if the virtual environment directory exists.
if [ ! -d "$VENV_DIR" ]; then
    echo ">>> Creating Python virtual environment in '$VENV_DIR'..."
    python3 -m venv "$VENV_DIR"
else
    echo ">>> Virtual environment '$VENV_DIR' already exists."
fi

# Activate the virtual environment.
echo ">>> Activating virtual environment..."
source "$VENV_DIR/bin/activate"

# Upgrade pip to the latest version.
echo ">>> Upgrading pip..."
pip install --upgrade pip

# Install maturin, the build tool for Rust-Python projects.
echo ">>> Installing maturin..."
pip install maturin

# Build the Rust project and install it into the current virtual environment.
# The 'develop' command creates an unoptimized build suitable for local development.
# For a production build, you can replace 'develop' with 'build --release'.
echo ">>> Building Rust library with maturin..."
maturin develop --release

echo "Build complete!"