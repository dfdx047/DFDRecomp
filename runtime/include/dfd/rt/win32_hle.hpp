#pragma once

#include "dfd/rt/runtime.hpp"

namespace dfd::rt {

// Registra todas as APIs HLE implementadas (kernel32, user32, winmm, advapi32, msvcrt, xinput)
// usando RegisterApi("dll", "func", handler).
void register_win32_hle_apis(Runtime& rt);

} // namespace dfd::rt
