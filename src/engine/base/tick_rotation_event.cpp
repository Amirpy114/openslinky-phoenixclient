// 0x6000: per-frame tick: rotation-delta tracking and the timed "tick" event (type 1)
#include "slinky/engine.h"
struct Rot { float yaw, pitch; };
extern "C" double tick_rotation_last_time;
extern "C" Rot tick_rotation_previous;
extern "C" const double threshold_0_002;
extern "C" char java_natives_world_module_manager[];
FN(void, update_frame_time, ());
FN(Rot, get_entity_rotation, (void *jvm, void *entity));
FN(Rot, rot_sub, (Rot a, Rot b));
FN(void, add_rotation_delta, (Rot rotation));
FN(float, get_partial_ticks, (void *jvm, void *object));
FN(void, set_rotation_active, (void *jvm, void *player, bool on));
struct TickEvent { long long type; Ctx *ctx; float pt; int z; double dt; char rest[0x28]; };
FN(void, dispatch_event, (void *mgr, TickEvent *e));
extern "C" void slinky_logf(const char *fmt, ...);
// Diagnostic: every 200th tick log how many handlers event type 1 has. A module whose effect does
// nothing while its toggle succeeded shows up here as handlers=0 (registration problem) instead of
// leaving the log silent (dispatch problem). Layout: Mgr{mods,count,cat[5],reg[27],lists[27]}.
static void log_tick_dispatch(Ctx *ctx, unsigned long long n) {
    char *mgr = java_natives_world_module_manager;
    unsigned long long registered = *(unsigned long long *)(mgr + 0x60 + 16 * 1 + 8);
    void **h = (void **)((char *)mgr + 0x210 + 8 * 1);
    void **list = h ? (void **)*h : 0;
    int handlers = 0;
    if (list) while (list[handlers]) handlers++;
    slinky_logf("tick: #%llu handlers=%d registered=%llu world=%p player=%p", n, handlers, registered, ctx->world, ctx->player);
}
extern "C" void tick_modules(Ctx *ctx, void *object, double now) {
    static unsigned long long tick_diag_count;
    if (tick_rotation_last_time == 0.0) tick_rotation_last_time = now;
    update_frame_time();
    if (!ctx->world || !ctx->player) {
        tick_rotation_last_time = now;
        return;
    }
    Rot d = rot_sub(get_entity_rotation(ctx->jvm, ctx->player), tick_rotation_previous);
    if (__builtin_bit_cast(unsigned long long, d) & 0x7fffffff7fffffffull) add_rotation_delta(d);
    double dt = now - tick_rotation_last_time;
    if (threshold_0_002 > dt) return;
    float partial_ticks = get_partial_ticks(ctx->jvm, object);
    TickEvent e = {1, ctx, partial_ticks, 0, dt, {}};
    dispatch_event(java_natives_world_module_manager, &e);
    if ((++tick_diag_count % 200) == 0) log_tick_dispatch(ctx, tick_diag_count);
    set_rotation_active(ctx->jvm, ctx->player, false);
    tick_rotation_last_time = now;
    tick_rotation_previous = get_entity_rotation(ctx->jvm, ctx->player);
}
