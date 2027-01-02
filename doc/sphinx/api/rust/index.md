(lief_rust_bindings)=

# {fa}`brands fa-rust` Rust

LIEF's Rust bindings use the Rust 2024 edition and require Rust **1.91.1** or later.

:::{note}
The API is documented here {sub-ref}`lief-rust-doc` and the nightly doc is
here: {sub-ref}`lief-rust-doc-nightly`.
:::

```toml
[package]
name    = "my-awesome-project"
version = "0.0.1"
edition = "2024"

[dependencies]
lief = { git = "https://github.com/lief-project/LIEF", branch = "main" }
```

:::{warning}
LIEF rust bindings are not on `docs.rs` because of network restrictions:
<https://github.com/rust-lang/docs.rs/issues/2563>
:::

## FFI Bindings

LIEF's Rust bindings are split into two parts:

1. `lief`: the high-level, idiomatic Rust API.
2. `lief-ffi`: the low-level FFI API based on [cxx](https://cxx.rs/).

Three additional crates support the build process:

- `lief-build`: build-script helper used by `lief-ffi` to fetch the
  pre-compiled artifacts and emit the `cargo` link directives.
- `lief-src`: build-script helper used by `lief-build` to build the
  LIEF bindings from source through cargo.
- `lief-ffigen`: helper generates the C++ side of the `cxx` bridge
  from the `#[cxx::bridge]` modules declared in `lief-ffi`.
  Comes with a CLI to generate C++ code with a command.

Building `lief-ffi` requires either using the `build-source` feature or
manually generating the bindings with `lief-ffigen` and compiling them
alongside `libLIEF`. Both options can take several minutes.

To save time, LIEF provides pre-compiled versions of these artifacts, which
are downloaded from GitHub (for releases) or an S3 bucket (for nightly
builds). Using pre-compiled versions can be enabled with the `precompiled`
feature which is enabled by default.

(lief-rust-precompiled)=

### `LIEF_RUST_PRECOMPILED`

If you want to link to a precompiled LIEF on your system, then set
`LIEF_RUST_PRECOMPILED` to point to the directory that contains these files:

```text
/home/romain/out
└── lib
    ├── libLIEF.a
    └── liblief-sys.a

1 directory, 2 files

LIEF_RUST_PRECOMPILED=/home/romain/out cargo build [...]
```

This variable can also be used when building in **offline** mode
(e.g., `cargo --offline`).

### Supported targets

LIEF builds precompiled FFI libraries for the Rust targets below. Nightly builds
cover a subset of the release targets. If an archive is unavailable, follow the
{ref}`build instructions <lief-rust-precompilation>` and set
`LIEF_RUST_PRECOMPILED`.

| Rust target                      | Platform and deployment requirements              |
| -------------------------------- | ------------------------------------------------- |
| `x86_64-unknown-linux-gnu`       | Linux with glibc 2.34+                            |
| `aarch64-unknown-linux-gnu`      | Linux with glibc 2.34+                            |
| `i686-unknown-linux-gnu`         | Linux with glibc 2.28+ and `SSE2`                 |
| `riscv64a23-unknown-linux-gnu`   | Linux with glibc 2.39+                            |
| `x86_64-unknown-linux-musl`      | Linux with `musl`, static linking                 |
| `aarch64-unknown-linux-musl`     | Linux with `musl`, static linking                 |
| `i686-unknown-linux-musl`        | Linux with `musl` and `SSE2`, static linking      |
| `riscv64gc-unknown-linux-musl`   | Linux with `musl`, static linking                 |
| `aarch64-linux-android`          | Android API level 30+                             |
| `armv7-linux-androideabi`        | Android API level 30+                             |
| `x86_64-linux-android`           | Android API level 30+                             |
| `x86_64-apple-darwin`            | macOS 11.0+ (Intel)                               |
| `aarch64-apple-darwin`           | macOS 11.0+ (Apple Silicon)                       |
| `aarch64-apple-ios`              | iOS 15.6+                                         |
| `x86_64-pc-windows-msvc`         | Windows MSVC with `/MT` or `/MD`                  |
| `aarch64-pc-windows-msvc`        | Windows MSVC with `/MT` or `/MD`                  |


(lief-rust-precompilation)=

### Precompilation

The assets of the pre-compiled output are:

1. LIEF static library: `LIEF.{a,lib}`
2. `liefsys.{a,lib}`: bridge between C++ and Rust

The LIEF static library must be compiled as described in the
{ref}`compilation_ref` section using the CMake option: `-DLIEF_RUST_API=ON`.

`liefsys.{a,lib}` is built in two steps. First, generate the C++ bridge
files with `lief-ffigen`:

```console
$ cargo build [--profile release] -p lief-ffigen
$ target/{release,debug}/lief-ffigen \
    --output-dir cxx-bridge/         \
    --source-dir lief-ffi/
```

Then compile them as a regular CMake-based library:

```console
$ cmake -GNinja                            \
    -S api/rust/cmake-ffi/                 \
    -B cxx-bridge-build/                   \
    -DLIEF_DIR=$INSTALL_DIR/lib/cmake/LIEF \
    -DLIEF_RUST_FFI_SRC=cxx-bridge/        \
    -DCMAKE_INSTALL_PREFIX=cxx-bridge-out/

$ ninja -C cxx-bridge-build/
```
