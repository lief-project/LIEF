//! x86/x86-64 architecture-related namespace

pub mod instruction;
#[allow(
    unknown_lints, // Clippy on Rust 1.85 predates this lint name.
    clippy::large_unopt_stack_frames,
    reason = "Clippy counts temporaries across all arms of the derived opcode formatter"
)]
pub mod opcodes;
pub mod operands;
pub mod registers;

#[doc(inline)]
pub use opcodes::Opcode;

#[doc(inline)]
pub use instruction::Instruction;

#[doc(inline)]
pub use operands::Operands;

#[doc(inline)]
pub use operands::Operand;
