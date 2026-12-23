// Fast Mine - break blocks faster.
//
// Two tricks:
//  - the pause between breaking one block and starting the next ("block hit delay") is
//    capped at "break_delay", and can count down faster;
//  - on the first tick of mining a block, the progress is jumped ahead so the block
//    breaks in 1/"speed" of the normal number of ticks.
//
// Callbacks (descriptor slots +0x48 / +0x168):
//   fast_mine_on_tick       every tick: shorten the block hit delay
//   fast_mine_on_late_tick  every tick, after mining progress was updated: skip ahead
#include "slinky/engine.h"
extern "C" void slinky_logf(const char *fmt, ...);

// ---- settings ----
extern "C" float fast_mine_break_delay_value;                  // "break_delay": longest delay allowed (ticks)
extern "C" unsigned char fast_mine_decr_block_hit_delay_value; // "decr_block_hit_delay": count the delay down twice as fast
extern "C" float fast_mine_speed;                              // "speed": 2 = blocks break in half the ticks

// ---- module state ----
extern "C" int fast_mine_last_block_hit_delay;    // block hit delay seen last tick
extern "C" float fast_mine_last_progress_value;   // mining progress seen last tick (0 = not mining)

// ---- game / engine functions ----
FN(void *, java_get_minecraft_player_controller, (void *jvm, void *minecraft));
FN(float, java_get_player_controller_mp_cur_block_damage_mp, (void *jvm, void *blk));          // mining progress, 0..1
FN(void, java_set_player_controller_mp_cur_block_damage_mp, (void *jvm, void *blk, float value));
FN(int, java_get_player_controller_mp_block_hit_delay, (void *jvm, void *blk));
FN(void, java_set_player_controller_mp_block_hit_delay, (void *jvm, void *blk, int value));
FN(float, libc_ceilf, (float v));

// First tick of mining a block seen in fast_mine_on_tick; the jump is applied in fast_mine_on_late_tick.
// (Both callbacks run after the controller has already updated the progress for this tick, so the
// transition 0 -> nonzero is only visible in on_tick before it overwrites last_progress.)
static unsigned char fast_mine_jump_pending;

extern "C" void fast_mine_on_tick(Hook *hook) {
    Ctx *ctx = hook->ctx;
    int delay = 0;
    void *controller = java_get_minecraft_player_controller(ctx->jvm, ctx->minecraft);
    if (controller) {
        float progress = java_get_player_controller_mp_cur_block_damage_mp(ctx->jvm, controller);
        unsigned char started = (progress != 0.0f && fast_mine_last_progress_value == 0.0f);
        if (started)
            fast_mine_jump_pending = 1;
        fast_mine_last_progress_value = progress;
        delay = java_get_player_controller_mp_block_hit_delay(ctx->jvm, controller);
        static int fm_start_diag;
        if (started && fm_start_diag++ < 24)
            slinky_logf("fastmine: start #%d ctrl=%p progress=%.4f delay=%d speed=%.2f break_delay=%.2f decr=%d",
                        fm_start_diag, controller, (double)progress, delay, (double)fast_mine_speed,
                        (double)fast_mine_break_delay_value, (int)fast_mine_decr_block_hit_delay_value);
        static int fm_delay_diag;
        static int fm_last_delay_seen = -1;
        if (delay != fm_last_delay_seen && fm_delay_diag++ < 20) {
            fm_last_delay_seen = delay;
            slinky_logf("fastmine: delay #%d ctrl=%p delay=%d break_delay=%.2f decr=%d progress=%.4f",
                        fm_delay_diag, controller, delay, (double)fast_mine_break_delay_value,
                        (int)fast_mine_decr_block_hit_delay_value, (double)progress);
        }
        if ((float)delay > fast_mine_break_delay_value) {
            // Longer than allowed: cap it.
            java_set_player_controller_mp_block_hit_delay(ctx->jvm, controller, (int)fast_mine_break_delay_value);
        } else if (delay > 0 && fast_mine_decr_block_hit_delay_value && delay == fast_mine_last_block_hit_delay) {
            // The game did not count it down this tick yet: take one off ourselves.
            java_set_player_controller_mp_block_hit_delay(ctx->jvm, controller, delay - 1);
        }
    }
    fast_mine_last_block_hit_delay = delay;
}

extern "C" void fast_mine_on_late_tick(Hook *hook) {
    if (!fast_mine_jump_pending)
        return;
    fast_mine_jump_pending = 0;
    Ctx *ctx = hook->ctx;
    void *controller = java_get_minecraft_player_controller(ctx->jvm, ctx->minecraft);
    if (!controller)
        return;

    // Only on the first tick of mining a block (progress went from 0 to something).
    float progress_per_tick = java_get_player_controller_mp_cur_block_damage_mp(ctx->jvm, controller);
    if (progress_per_tick == 0.0f)
        return;

    // Ticks the block normally takes, and ticks we want it to take.
    long long normal_ticks = (long long)libc_ceilf(1.0f / progress_per_tick);
    double wanted = 1.0 / (double)fast_mine_speed / (double)progress_per_tick;
    long long wanted_ticks = (long long)libc_ceilf((float)wanted);

    // Jump ahead by the difference.
    unsigned int ticks_done = (unsigned int)((int)normal_ticks - (int)wanted_ticks + 1);
    if ((int)ticks_done < 1)
        ticks_done = 1;
    float new_progress = (float)(long long)ticks_done * progress_per_tick;
    static int fm_jump_diag;
    if (fm_jump_diag++ < 24)
        slinky_logf("fastmine: jump #%d ctrl=%p progress=%.4f speed=%.2f normal=%lld wanted=%.2f wanted_ticks=%lld ticks_done=%u new_progress=%.4f",
                    fm_jump_diag, controller, (double)progress_per_tick, (double)fast_mine_speed,
                    normal_ticks, wanted, wanted_ticks, ticks_done, (double)new_progress);
    java_set_player_controller_mp_cur_block_damage_mp(ctx->jvm, controller, new_progress);
}
