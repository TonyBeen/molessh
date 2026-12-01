#pragma once

// Only the project-controlled LLVM plugin consumes this annotation.
#if defined(MOLESSH_OBFUSCATE) && defined(__clang__)
#define MOLESSH_PROTECTED __attribute__((annotate("sub"), noinline))
#define MOLESSH_PROTECTED_FLOW __attribute__((annotate("fla sub"), noinline))
#else
#define MOLESSH_PROTECTED
#define MOLESSH_PROTECTED_FLOW
#endif
