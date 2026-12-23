// Engine-side types and helpers shared by the recoded module logic.
// Everything is named after its original RVA until its purpose is understood.
#pragma once
#include "slinky/api.h"

// Per-hook context handed to every module callback (rcx at +0x08 points here).
struct Ctx {
    void *jvm;              // +0x00  JNI/JVM handle passed as the first argument of every java_* call
    void *module_manager;   // +0x08  target of queue_module_toggle
    void *profile_list;     // +0x10
    void *minecraft;        // +0x18  Minecraft instance
    void *world;            // +0x20  client world
    void *player;           // +0x28  local player entity
    void *key_state_table;  // +0x30
    void *target;           // +0x38  current combat target record (entity, squared distance, ...)
    unsigned char in_game;  // +0x40  non-zero while a world is loaded
};

// Current combat target record (Ctx::target)
struct CombatTarget {
    void *padding_00;
    void *ent;              // +0x08  target entity
    double dist2;           // +0x10  squared distance to it
    unsigned char valid;    // +0x18
};

// Hook argument block (rcx of every descriptor callback).
struct Hook {
    char pad0[8];
    Ctx *ctx;           // +0x08
};

#define FN(ret, name, args) extern "C" ret name args

// Variant-2 bring-up tracing: log the first calls of a hook native. When the client hangs inside one
// of them, the last "hook: <name> enter" line in %TEMP%\slinky.log names the one that never returned.
// Public release builds compile all diagnostics out so their format strings never enter the binary.
// The no-op keeps the per-file `extern "C" void slinky_logf(const char *fmt, ...);` declarations valid
// after the macro expands the parameter list away.
#ifdef SLINKY_RELEASE
extern "C" __attribute__((always_inline)) inline void slinky_logf_noop() {}
#define slinky_logf(...) slinky_logf_noop()
#define HOOK_TRACE(tag) ((void)0)
#else
#define HOOK_TRACE(tag) do { static int hook_trace_n_; if (hook_trace_n_ < 3) { hook_trace_n_++; slinky_logf("hook: %s enter #%d", tag, hook_trace_n_); } } while (0)
#endif
