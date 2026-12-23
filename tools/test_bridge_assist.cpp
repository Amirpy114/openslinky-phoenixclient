// Offline tick-simulation harness for src/logic/block/bridge_assist.cpp.
//
// The real module source is compiled against tiny JNI/engine stubs so the sneak
// press / keep / release state machine can be exercised without launching the
// game. Built as a CRT-less DLL (same flags the client uses) and driven from
// PowerShell through the exports below:
//
//   run_tests()      -> number of failed checks
//   check_count()    -> number of checks
//   check_name(i)    -> name of check i
//   check_result(i)  -> 1 = passed, 0 = failed
//   trace_count()    -> number of recorded key writes / presses
//   trace_tick(i)    -> simulated tick of trace entry i
//   trace_value(i)   -> 1 = pressed, 0 = released
#include "../src/logic/block/bridge_assist.cpp"

extern "C" int _fltused = 0;   // MSVC CRT marker: we link without a CRT

// ---- module globals expected from data.s ----
extern "C" {
int bridge_assist_activation_mode = 0;
unsigned char bridge_assist_only_while_sneak_held = 0;
unsigned char bridge_assist_only_when_looking_down = 0;
unsigned char bridge_assist_only_while_not_rising = 0;
unsigned char bridge_assist_only_few_ticks_after_landing = 0;
unsigned char bridge_assist_also_air_while_falling = 0;
unsigned char bridge_assist_randomise = 0;
unsigned char bridge_assist_edge_only_placing = 0;
float bridge_assist_edge_margin = 0.2f;
float bridge_assist_release_delay = 3.0f;

char bridge_assist_module_descriptor[16] = "bridge_assist";
unsigned char bridge_assist_sneak_held_by_us = 0;
unsigned char bridge_assist_placing = 0;
unsigned char bridge_assist_restrict_placing_edge = 0;
int bridge_assist_cooldown_after_sneaking_ticks = 0;
int bridge_assist_ticks_left_hold = 0;
float bridge_assist_release_timer = 0.0f;
char bridge_assist_rng_states[256] = {0};
char bridge_assist_rng_states_second[256] = {0};
char bridge_assist_rng_states_third[256] = {0};

const float random_range_bound_neg_0_5 = -0.5f;
const float random_range_bound_0_5_in_bridge_assist = 0.5f;
const float random_range_bound_0_04_in_bridge_assist = 0.04f;
const float random_range_bound_0_08_in_bridge_assist = 0.08f;
const float random_range_bound_3_in_bridge_assist = 3.0f;
const float random_range_bound_0_15_in_bridge_assist = 0.15f;
}

// ---- simulated game state ----
static bool g_pressed = false;     // KeyBinding.pressed (isKeyDown / sneaking)
static bool g_physical = false;    // physical button state (key code field)
static bool g_on_ground = true;
static double g_x = 0.5, g_y = 1.0, g_z = 10.75;
static double g_motion_z = 0.5;    // 0.5 => next position is past the edge
static float g_yaw = 90.0f, g_pitch = 80.0f, g_forward = 0.0f;
static int g_sim_tick = 0;
static int g_press_writes = 0, g_release_writes = 0;
static bool g_hit = false;         // crosshair on a block (for bridge_assist_place tests)
static int g_hit_type = 0, g_hit_side = 0;
static double g_motion_y = 0.0;
static Vec3 g_hit_pos = {0.5, 0.5, 10.75};

// ---- trace + check bookkeeping ----
static int g_trace_tick[256];
static int g_trace_value[256];
static int g_trace_n = 0;

static const char *g_names[64];
static int g_results[64];
static int g_checks = 0;
static int g_failures = 0;

static void trace(int pressed) {
    if (g_trace_n < 256) {
        g_trace_tick[g_trace_n] = g_sim_tick;
        g_trace_value[g_trace_n] = pressed;
        g_trace_n++;
    }
}

#ifndef SLINKY_RELEASE
extern "C" void slinky_logf(const char *, ...) {}   // diagnostics are compiled out of the test
#endif

static double d_floor(double v) {
    double t = (double)(long long)v;
    if (t > v)
        t -= 1.0;
    return t;
}

static double d_fmod(double a, double b) { return a - d_floor(a / b) * b; }

static bool world_solid(int x, int y, int z) {
    (void)x;
    return y == 0 && z <= 10;   // the floor ends at z = 11
}

extern "C" {
void *get_game_settings(void *, void *) { return (void *)0x100; }
void *java_get_game_settings_sneak_key(void *, void *) { return (void *)0x107; }
unsigned char java_get_key_binding_key_code(void *, void *) { return g_physical ? 1 : 0; }
int get_event_key(void *, void *) { return 42; }
void java_set_key_binding_pressed(void *, void *, unsigned char on) {
    if (on) {
        g_pressed = true;
        g_press_writes++;
    } else {
        g_pressed = false;
        g_release_writes++;
    }
    trace(on ? 1 : 0);
}
void track_owner(void *, void *, unsigned char) {}
void *java_get_minecraft_object_mouse_over(void *, void *) { return g_hit ? (void *)0x600 : nullptr; }
int java_get_moving_object_position_type_ordinal(void *, void *) { return g_hit_type; }
unsigned java_get_variant(void *, void *) { return (unsigned)g_hit_side; }
unsigned char java_get_entity_on_ground(void *, void *) { return g_on_ground ? 1 : 0; }
void *java_get_game_settings_forward_key(void *, void *) { return (void *)0x101; }
void *java_get_game_settings_back_key(void *, void *) { return (void *)0x102; }
void *java_get_game_settings_left_key(void *, void *) { return (void *)0x103; }
void *java_get_game_settings_right_key(void *, void *) { return (void *)0x104; }
unsigned char is_key_down(void *, void *k) {
    if (k == (void *)0x107)   // the sneak binding: KeyBinding.isKeyDown == pressed
        return g_pressed ? 1 : 0;
    if (k == (void *)0x102)   // back key
        return 1;
    return 0;
}
void *item_held_hotbar_slot(void *, void *) { return (void *)0x200; }
unsigned char block_entity_id(void *, void *) { return 1; }   // holding a block
Rot get_entity_rotation(void *, void *) { return Rot{g_yaw, g_pitch}; }
unsigned char is_sneaking(void *, void *) { return g_pressed ? 1 : 0; }
void *java_call_entity_living_base_get_position(void *, void *) { return (void *)0x300; }
double libc_fmod(double x, double y) { return d_fmod(x, y); }
double libc_floor(double x) { return d_floor(x); }
Vec3 java_get_entity_pos_x(void *, void *) { return Vec3{g_x, g_y, g_z}; }
unsigned char java_variant(void *) { return 0; }
Vec3 vec3_add_eye_height_sneak(Vec3 v) { return Vec3{v.x, v.y + 1.54, v.z}; }
void *java_get_moving_object_position_hit_vec(void *, void *) { return (void *)0x400; }
Vec3 java_get_vec3_x_coord(void *, void *p) {
    return p == (void *)0x400 ? g_hit_pos : Vec3{g_x, g_y, g_z};
}
Vec3 java_get_adjacent_block_position(void *, void *) { return Vec3{0, 0, 0}; }
float java_get_entity_living_base_move_forward(void *, void *) { return g_forward; }
Vec3 java_get_entity_motion_x(void *, void *) { return Vec3{0, g_motion_y, g_motion_z}; }
void *java_get_entity_bounding_box(void *, void *) { return (void *)0x500; }
Box java_get_axis_aligned_bb_min_x(void *, void *) {
    return Box{g_x - 0.3, g_y, g_z - 0.3, g_x + 0.3, g_y + 1.8, g_z + 0.3};
}
Vec3 vec3_make(double x, double y, double z) { return Vec3{x, y, z}; }
Vec3 vec3_add(Vec3 a, Vec3 b) { return Vec3{a.x + b.x, a.y + b.y, a.z + b.z}; }
float java_get_entity_living_base_land_movement_factor(void *, void *) { return 1.0f; }
Vec3 horizontal_motion(Rot, float, float, float) { return Vec3{0, 0, 0}; }
void *java_call_variant(void *, void *, int x, int y, int z) {
    return (void *)(long long)(world_solid(x, y, z) ? 1 : 0);
}
int get_block_id(void *, void *block) { return (int)(long long)block; }
Range rot_make_floats(float lo, float hi) { return Range{lo, hi}; }
float walk_update(void *, Range r, double) { return r.lo; }
unsigned char walk_should_change(void *, Range, double) { return 0; }
float random_rotation(Range r) { return r.lo; }
}

// ---- harness ----
static Ctx g_ctx;
static Hook g_hook;

static void reset_module(int activation_mode) {
    bridge_assist_activation_mode = activation_mode;
    bridge_assist_only_while_sneak_held = 0;
    bridge_assist_only_when_looking_down = 0;
    bridge_assist_only_while_not_rising = 0;
    bridge_assist_only_few_ticks_after_landing = 0;
    bridge_assist_also_air_while_falling = 0;
    bridge_assist_randomise = 0;
    bridge_assist_edge_only_placing = 0;
    bridge_assist_edge_margin = 0.2f;
    bridge_assist_release_delay = 3.0f;
    bridge_assist_sneak_held_by_us = 0;
    bridge_assist_placing = 0;
    bridge_assist_restrict_placing_edge = 0;
    bridge_assist_cooldown_after_sneaking_ticks = 0;
    bridge_assist_ticks_left_hold = 0;
    bridge_assist_release_timer = 0.0f;
    g_pressed = false;
    g_physical = false;
    g_on_ground = true;
    g_x = 0.5;
    g_y = 1.0;
    g_z = 10.75;
    g_motion_z = 0.5;   // next position is over air: at the edge
    g_motion_y = 0.0;
    g_yaw = 90.0f;
    g_pitch = 80.0f;
    g_forward = 0.0f;
    g_hit = false;
    g_hit_type = 0;
    g_hit_side = 0;
    g_hit_pos = Vec3{0.5, 0.5, 10.75};
    g_press_writes = 0;
    g_release_writes = 0;
    g_sim_tick = 0;
    g_ctx.jvm = (void *)0x10;
    g_ctx.minecraft = (void *)0x20;
    g_ctx.world = (void *)0x30;
    g_ctx.player = (void *)0x40;
    g_ctx.in_game = 1;
    g_hook.pad0[0] = 0;
    g_hook.ctx = &g_ctx;
}

static void tick() {
    g_sim_tick++;
    bridge_assist_tick(&g_hook);
}

static void check(bool ok, const char *name) {
    if (g_checks < 64) {
        g_names[g_checks] = name;
        g_results[g_checks] = ok ? 1 : 0;
        g_checks++;
    }
    if (!ok)
        g_failures++;
}

static void scenario_a() {
    // A: original reference: not sneaking, next step is over air -> press sneak.
    reset_module(1);
    tick();
    check(g_pressed && bridge_assist_sneak_held_by_us == 1 && g_press_writes == 1,
          "A presses sneak at the edge");
    check(bridge_assist_release_timer == 0.0f, "A pressing does not reset the release timer");
}

static void scenario_b() {
    // B: safe ground / airborne press conditions.
    reset_module(1);
    g_motion_z = 0.0;               // safe block under the next position
    tick();
    check(!g_pressed && g_press_writes == 0, "B does not press when the ground is safe");
    g_on_ground = false;
    g_motion_z = 0.5;
    tick();
    check(!g_pressed && g_press_writes == 0, "B does not press in the air with Sneak-on-jump off");
    bridge_assist_also_air_while_falling = 1;
    g_motion_y = -0.1;              // falling
    tick();
    check(!g_pressed && g_press_writes == 0, "B does not press while falling even with Sneak-on-jump on");
    g_motion_y = 0.0;               // rising / level
    tick();
    check(g_pressed && g_press_writes == 1, "B presses at the edge in the air when not falling");
}

static void scenario_c() {
    // C: release timer counts safe ticks down and releases sneak at <= 0.
    reset_module(1);
    bridge_assist_release_delay = 3.0f;
    tick();                          // press at edge, timer stays 0
    g_motion_z = 0.0;                // safe ground
    tick();                          // timer 0 -> -1 -> release, new timer 3 + (-1) = 2
    check(!g_pressed && g_release_writes == 1 && g_press_writes == 1,
          "C first safe tick releases with zero initial timer");
    check(bridge_assist_release_timer > 1.99f && bridge_assist_release_timer < 2.01f,
          "C release sets timer to delay + remainder (2.0)");
    tick();
    check(!g_pressed && g_release_writes == 1, "C does not release twice while safe");
    g_motion_z = 0.5;                // back at the edge -> press, timer stays 2
    tick();
    check(g_pressed && g_press_writes == 2, "C re-presses at the edge");
    g_motion_z = 0.0;
    tick();                          // 2 -> 1, hold
    check(g_pressed && bridge_assist_release_timer > 0.99f, "C holds on first safe tick");
    tick();                          // 1 -> 0, release, timer 3 + 0 = 3
    check(!g_pressed && g_release_writes == 2, "C releases on second safe tick");
    g_motion_z = 0.5;
    tick();                          // press, timer stays 3
    g_motion_z = 0.0;
    tick();
    tick();
    bool held_two = g_pressed && bridge_assist_release_timer > 0.99f;
    tick();
    check(held_two && !g_pressed && g_release_writes == 3,
          "C steady state releases after 3 consecutive safe ticks");
}

static void scenario_d() {
    // D: only_while_sneak_held = 0 requires the player NOT to hold sneak physically.
    reset_module(1);
    tick();                          // module presses at edge
    g_physical = true;
    g_pressed = true;
    tick();                          // conditions fail -> restore physical state and clear control
    check(bridge_assist_sneak_held_by_us == 0, "D physical sneak clears module ownership");
    g_motion_z = 0.0;
    for (int i = 0; i < 10; i++)
        tick();
    check(g_pressed && g_release_writes == 0 && bridge_assist_sneak_held_by_us == 0,
          "D never releases a physically held sneak");
    g_physical = false;
    g_pressed = false;
    g_motion_z = 0.5;
    int presses_before = g_press_writes;
    tick();
    check(g_pressed && bridge_assist_sneak_held_by_us == 1 && g_press_writes == presses_before + 1,
          "D re-presses at the edge after the physical key is let go");
}

static void scenario_e() {
    // E: activation_mode 0 only affects the placing flag, never the auto-sneak itself.
    reset_module(0);
    g_motion_z = 0.5;
    tick();
    check(g_pressed && bridge_assist_placing == 0 && bridge_assist_sneak_held_by_us == 1,
          "E mode 0 still presses sneak at the edge with placing flag 0");
}

static void scenario_f() {
    // F: already sneaking in the air while not falling -> CHECK_EDGE; falling -> COUNT_DOWN.
    reset_module(1);
    bridge_assist_also_air_while_falling = 1;
    bridge_assist_edge_only_placing = 1;
    bridge_assist_release_delay = 3.0f;
    bridge_assist_release_timer = 3.0f;
    g_on_ground = false;
    g_pressed = true;
    g_motion_z = 0.5;
    g_motion_y = 0.0;
    tick();                          // rising at the edge -> CHECK_EDGE -> edge true -> KEEP
    check(g_pressed && g_release_writes == 0 && bridge_assist_restrict_placing_edge == 1,
          "F rising at the edge keeps sneak and restricts placing");
    g_motion_z = 0.0;
    tick();                          // rising, edge safe -> timer 3 -> 2
    check(g_pressed && bridge_assist_release_timer > 1.99f,
          "F rising over safe ground counts the timer down");
    g_motion_y = -0.1;               // falling -> COUNT_DOWN even at the edge
    g_motion_z = 0.5;
    tick();                          // timer 2 -> 1
    check(g_pressed && bridge_assist_release_timer > 0.99f,
          "F falling counts down instead of checking the edge");
    tick();                          // timer 1 -> 0 -> release
    check(!g_pressed && g_release_writes == 1, "F falling releases after the timer runs out");
}

static void scenario_g() {
    // G: randomize adds the sampled walk value to the release delay.
    reset_module(1);
    bridge_assist_randomise = 1;
    bridge_assist_release_delay = 3.0f;
    g_motion_z = 0.0;
    tick();                          // first press? safe edge, not sneaking -> no press
    // Press at the edge first.
    g_pressed = false;
    g_motion_z = 0.5;
    tick();                          // press (safe? edge true)
    check(g_pressed && g_press_writes == 1, "G presses at the edge");
    g_motion_z = 0.0;
    tick();                          // timer 0 -> -1 release; delay = 3 + (-0.5) = 2.5; timer = 1.5
    check(!g_pressed && g_release_writes == 1 &&
          bridge_assist_release_timer > 1.49f && bridge_assist_release_timer < 1.51f,
          "G randomized release sets timer to sampled delay + remainder");
    g_motion_z = 0.5;
    tick();                          // re-press, timer stays 1.5
    g_motion_z = 0.0;
    tick();                          // 1.5 -> 0.5 hold
    check(g_pressed && bridge_assist_release_timer > 0.49f, "G randomized delay holds on first safe tick");
    tick();                          // 0.5 -> -0.5 release
    check(!g_pressed && g_release_writes == 2, "G randomized delay releases on second safe tick");
}

static void scenario_h() {
    // H: failed conditions restore a physical hold, leave the timer alone, and stop control.
    reset_module(1);
    bridge_assist_release_delay = 3.0f;
    bridge_assist_release_timer = 2.5f;
    tick();                          // press at edge
    g_physical = true;
    g_pressed = true;
    tick();                          // conditions fail -> writes sneak_held=1, held_by_us=0
    check(bridge_assist_sneak_held_by_us == 0 && g_pressed && g_release_writes == 0,
          "H failed condition restores physical Shift and clears control");
    g_motion_z = 0.0;
    for (int i = 0; i < 12; i++)
        tick();
    check(bridge_assist_release_timer == 2.5f && g_release_writes == 0 && g_pressed,
          "H failed conditions never touch the release timer or release the key");
    g_physical = false;
    g_pressed = false;
    g_motion_z = 0.5;
    tick();                          // conditions pass -> press at edge; timer unchanged
    check(g_pressed && bridge_assist_sneak_held_by_us == 1 && bridge_assist_release_timer == 2.5f,
          "H pressing again keeps the existing release timer");
    g_motion_z = 0.0;
    tick();                          // 2.5 -> 1.5 hold
    tick();                          // 1.5 -> 0.5 hold
    tick();                          // 0.5 -> -0.5 release
    check(!g_pressed && g_release_writes == 1, "H resumed control releases after the delay");
}

static void setup_hold_profile() {
    reset_module(1);
    bridge_assist_only_while_sneak_held = 1;
    bridge_assist_only_when_looking_down = 1;
    bridge_assist_only_few_ticks_after_landing = 1;
    bridge_assist_also_air_while_falling = 1;
    bridge_assist_edge_only_placing = 1;
    bridge_assist_cooldown_after_sneaking_ticks = 20;
    bridge_assist_release_delay = 1.9928254f;
    bridge_assist_release_timer = bridge_assist_release_delay;
    g_physical = true;
    g_pressed = true;
    g_forward = -1.0f;
    g_pitch = 80.0f;
    g_motion_z = 0.5f;
}

static void scenario_i() {
    // I: profile(5): require_sneak/looking_down/holding_blocks, sneak_on_jump,
    //    avoid_double_sneak. Player physically holds Shift and walks backwards.
    setup_hold_profile();
    tick();                          // at the edge: CHECK_EDGE -> KEEP; timer unchanged
    check(g_pressed && g_physical && g_release_writes == 0 && g_press_writes == 0,
          "I hold-mode keeps physical sneak at the edge");
    check(bridge_assist_restrict_placing_edge == 1 && bridge_assist_release_timer > 1.99f,
          "I edge tick sets placing restriction and keeps timer");
    g_motion_z = 0.0f;               // safe ground
    tick();                          // timer 1.99 -> 0.99, hold
    check(g_pressed && g_physical && bridge_assist_release_timer > 0.99f,
          "I delay keeps sneak on first safe tick");
    tick();                          // timer 0.99 -> -0.01 -> release pressed=0 despite Shift
    check(!g_pressed && g_physical && g_release_writes == 1 &&
          bridge_assist_release_timer > 1.97f && bridge_assist_release_timer < 1.99f,
          "I hold-mode clears pressed on safe ground despite physical Shift");
    tick();                          // stays safe and unsneaked
    check(!g_pressed && g_release_writes == 1 && g_press_writes == 0 && bridge_assist_restrict_placing_edge == 0,
          "I hold-mode stays unsneaked and clears placing restriction while safe");
    g_motion_z = 0.5f;               // back at the edge -> module presses
    tick();
    check(g_pressed && g_press_writes == 1 && bridge_assist_sneak_held_by_us == 1 &&
          bridge_assist_restrict_placing_edge == 1,
          "I hold-mode re-presses at the edge");
}

static void scenario_j() {
    // J: while the module controls a physical Shift hold, a failed condition must
    //    hand the key back in its physical state (pressed) and stop controlling it.
    setup_hold_profile();
    tick();
    g_motion_z = 0.0f;
    tick();
    tick();                          // module released pressed while Shift stays held
    bool j_released = !g_pressed && g_physical;
    g_pitch = 30.0f;                 // look up: require_looking_down fails
    tick();
    check(j_released, "J module unsneaks physical hold before condition fails");
    check(g_pressed && g_physical && bridge_assist_sneak_held_by_us == 0,
          "J failed condition restores physical Shift and clears control");
}

static void scenario_k() {
    // K: right-click place handler follows the original condition:
    //    restrict=1 and aimed at the edge below -> set +0x11 (cancel) and return;
    //    otherwise allow the click, and holding a block arms the 20-tick cooldown.
    g_hit = true;
    g_hit_type = 1;
    g_hit_side = 2;
    g_on_ground = true;
    g_yaw = 45.0f;

    bridge_assist_restrict_placing_edge = 1;
    bridge_assist_cooldown_after_sneaking_ticks = 0;
    g_hit_pos = Vec3{1.05, 0.5, 10.05};   // both horizontal fractions near a corner -> helper false
    PlaceEvt h = {};
    h.ctx = &g_ctx;
    bridge_assist_place(&h);
    check(h.cancel == 0 && bridge_assist_cooldown_after_sneaking_ticks == 20,
          "K helper false: click allowed and cooldown armed");

    bridge_assist_restrict_placing_edge = 1;
    bridge_assist_cooldown_after_sneaking_ticks = 0;
    g_hit_pos = Vec3{0.5, 0.5, 10.75};    // middle of the face below -> helper true
    h = {};
    h.ctx = &g_ctx;
    bridge_assist_place(&h);
    check(h.cancel == 1 && bridge_assist_cooldown_after_sneaking_ticks == 0,
          "K helper true: original module sets the cancel/flag byte and returns");

    bridge_assist_restrict_placing_edge = 1;
    bridge_assist_cooldown_after_sneaking_ticks = 0;
    g_hit_pos = Vec3{0.5, 0.5, 10.75};
    h = {};
    h.ctx = &g_ctx;
    h.flag = 1;                         // left click: not a placement
    bridge_assist_place(&h);
    check(h.cancel == 0 && bridge_assist_cooldown_after_sneaking_ticks == 0,
          "K left click is ignored by the place handler");
}

static void (*const g_scenarios[11])() = {scenario_a, scenario_b, scenario_c, scenario_d,
                                          scenario_e, scenario_f, scenario_g, scenario_h,
                                          scenario_i, scenario_j, scenario_k};

extern "C" __declspec(dllexport) int run_scenario(int id) {
    g_checks = 0;
    g_failures = 0;
    g_trace_n = 0;
    if (id < 0 || id >= 11)
        return -1;
    g_scenarios[id]();
    return g_failures;
}

extern "C" __declspec(dllexport) int run_tests() {
    g_checks = 0;
    g_failures = 0;
    for (int i = 0; i < 11; i++)
        g_scenarios[i]();
    return g_failures;
}

extern "C" __declspec(dllexport) int check_count() { return g_checks; }
extern "C" __declspec(dllexport) const char *check_name(int i) {
    return (i >= 0 && i < g_checks) ? g_names[i] : "";
}
extern "C" __declspec(dllexport) int check_result(int i) {
    return (i >= 0 && i < g_checks) ? g_results[i] : 0;
}
extern "C" __declspec(dllexport) int trace_count() { return g_trace_n; }
extern "C" __declspec(dllexport) int trace_tick(int i) {
    return (i >= 0 && i < g_trace_n) ? g_trace_tick[i] : -1;
}
extern "C" __declspec(dllexport) int trace_value(int i) {
    return (i >= 0 && i < g_trace_n) ? g_trace_value[i] : -1;
}

extern "C" int __stdcall DllMain(void *, unsigned, void *) { return 1; }
