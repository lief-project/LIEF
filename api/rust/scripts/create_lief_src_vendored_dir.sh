#!/bin/sh
# Helper script to generate the `vendored` directory in the
# `lief-src` crate. Run this script before using `cargo package`
# to make sure the LIEF source is vendored inside the crate.

# Go to script directory
cd $(dirname -- $0)

# Go into lief-src crate
cd ../crates/lief-src

# Ensure we have an empty vendored directory
if [ -d vendored ]; then
    echo "Recreating 'vendored' directory"
    rm -r vendored/*
else
    echo "Creating 'vendored' directory"
    mkdir vendored
fi

# Go into lief-src/vendored
cd vendored

# Link LIEF source base
ln -s ../../../../../CMakeLists.txt ./CMakeLists.txt
ln -s ../../../../../cmake/ ./cmake
ln -s ../../../../../src/ ./src
ln -s ../../../../../include/ ./include
ln -s ../../../../../config/ ./config

# Link third-party packages
mkdir third-party
ln -s ../../../../../../third-party/json-3.12.0.zip ./third-party/json-3.12.0.zip
ln -s ../../../../../../third-party/mbedtls-4.2.0.r0.gece41aa84d.zip ./third-party/mbedtls-4.2.0.r0.gece41aa84d.zip
ln -s ../../../../../../third-party/spdlog-1.17.0.zip ./third-party/spdlog-1.17.0.zip
ln -s ../../../../../../third-party/frozen-1a6065f.zip ./third-party/frozen-1a6065f.zip
ln -s ../../../../../../third-party/expected-1.3.1.zip ./third-party/expected-1.3.1.zip
ln -s ../../../../../../third-party/utfcpp-5.0.0.zip ./third-party/utfcpp-5.0.0.zip
ln -s ../../../../../../third-party/tcb-span-b70b0ff.zip ./third-party/tcb-span-b70b0ff.zip

# Link Rust API specific parts
mkdir -p api/rust
ln -s ../../../../../../api/CMakeLists.txt ./api/CMakeLists.txt
ln -s ../../../../../../../api/rust/CMakeLists.txt ./api/rust/CMakeLists.txt
ln -s ../../../../../../../api/rust/cmake-ffi/ ./api/rust/cmake-ffi
ln -s ../../../../../../../api/rust/include/ ./api/rust/include
ln -s ../../../../../../../api/rust/src/ ./api/rust/src

echo "Created all symlinks in the 'vendored' directory"
