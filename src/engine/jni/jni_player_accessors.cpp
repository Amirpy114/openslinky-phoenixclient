// JNI: local-player accessors.
// cflags: /Ob1 /clang:-fno-slp-vectorize
#include "slinky/engine.h"
#include "slinky/jcall.h"
struct Rot { float yaw, pitch; };
struct Vec3 { double x, y, z; };
FN(Vec3, vec3_make, (double x, double y, double z));

// ---- Phoenix (LWJGL3/GLFW) input bridge ----
// Phoenix has no org.lwjgl.input.Mouse/Keyboard. Its input is the GLFW wrapper qV plus the
// game's mouse handler LR.a (LS, extends rf):
//   rf.jX() grabs (GLFW_CURSOR_DISABLED), rf.jY() releases (GLFW_CURSOR_NORMAL),
//   rf.ha() returns the grabbed flag.
// qV.a(LsQ;I)Z / qV.b(LsQ;I)Z are glfwGetKey / glfwGetMouseButton == GLFW_PRESS.
// Everything is resolved once through the game's class loader (ids->gameClassLoader).
struct PhxInput {
    int state;             // 0 unresolved, 1 ready, -1 unavailable
    jclass mc;             // global ref: LR
    jclass qe;             // global ref: qV
    jfieldID instance;     // LR.v  : LLR;   (Minecraft singleton)
    jfieldID mouse;        // LR.a  : LLS;   (mouse handler)
    jfieldID window;       // LR.d  : LsQ;   (window wrapper)
    jmethodID grab;        // rf.jX ()V
    jmethodID release;     // rf.jY ()V
    jmethodID grabbed;     // rf.ha ()Z
    jmethodID key_down;    // qV.a (LsQ;I)Z
    jmethodID button_down; // qV.b (LsQ;I)Z
    jmethodID cursor_mode; // qV.a (LsQ;IDD)V : (window, glfw cursor mode, x, y)
    jfieldID posx;         // rf.s D (stored cursor x)
    jfieldID posy;         // rf.t D (stored cursor y)
    jfieldID grabbed_flag; // rf.eH Z (1 while GLFW_CURSOR_DISABLED, read by ha)
};
static PhxInput phx_input;
extern "C" void slinky_logf(const char *fmt, ...);

static jclass phx_load_class(Jvm *jvm, const char *name) {
    JNIEnv *env = jvm->env;
    jobject loader = (jobject)jvm->ids->gameClassLoader;
    jmethodID load = (jmethodID)jvm->ids->gameClassLoaderLoadClass;
    if (!loader || !load) return 0;
    jstring s = (*env)->NewStringUTF(env, name);
    if (!s) return 0;
    jclass c = (jclass)(*env)->CallObjectMethod(env, loader, load, s);
    (*env)->DeleteLocalRef(env, s);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return 0; }
    return c;
}

static int phx_input_init(Jvm *jvm) {
    if (phx_input.state) return phx_input.state > 0;
    JNIEnv *env = jvm->env;
    // Phoenix 3.8.5+ re-obfuscation: Minecraft=Dua, mouse handler=Zdg (extends raf), GLFW wrapper=PYd.
    jclass mc = phx_load_class(jvm, "Dua");
    jclass lb = phx_load_class(jvm, "Zdg");
    jclass qe = phx_load_class(jvm, "PYd");
    if (!mc || !lb || !qe) {
        slinky_logf("phxinput: class missing mc=%d lb=%d qe=%d", mc != 0, lb != 0, qe != 0);
        phx_input.state = -1;
        return 0;
    }
    phx_input.instance = (*env)->GetStaticFieldID(env, mc, "u1m", "LDua;");
    phx_input.mouse    = (*env)->GetFieldID(env, mc, "uMf", "LZdg;");
    phx_input.window   = (*env)->GetFieldID(env, mc, "pTf", "Lsod;");
    phx_input.grab     = (*env)->GetMethodID(env, lb, "Cdg", "()V");
    phx_input.release  = (*env)->GetMethodID(env, lb, "K9a", "()V");
    phx_input.grabbed  = (*env)->GetMethodID(env, lb, "jho", "()Z");
    phx_input.key_down = (*env)->GetStaticMethodID(env, qe, "uMf", "(Lsod;I)Z");
    phx_input.button_down = (*env)->GetStaticMethodID(env, qe, "Hyg", "(Lsod;I)Z");
    phx_input.cursor_mode = (*env)->GetStaticMethodID(env, qe, "uMf", "(Lsod;IDD)V");
    phx_input.posx = (*env)->GetFieldID(env, lb, "Txg", "D");
    phx_input.posy = (*env)->GetFieldID(env, lb, "Qfb", "D");
    phx_input.grabbed_flag = (*env)->GetFieldID(env, lb, "Qpe", "Z");
    int ok = phx_input.instance && phx_input.mouse && phx_input.window && phx_input.grab &&
             phx_input.release && phx_input.grabbed && phx_input.key_down && phx_input.button_down &&
             phx_input.cursor_mode && phx_input.posx && phx_input.posy && phx_input.grabbed_flag;
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); ok = 0; }
    slinky_logf("phxinput: ids inst=%d mouse=%d win=%d grab=%d rel=%d gr=%d key=%d btn=%d",
                phx_input.instance != 0, phx_input.mouse != 0, phx_input.window != 0,
                phx_input.grab != 0, phx_input.release != 0, phx_input.grabbed != 0,
                phx_input.key_down != 0, phx_input.button_down != 0);
    if (ok) {
        phx_input.mc = (jclass)(*env)->NewGlobalRef(env, mc);
        phx_input.qe = (jclass)(*env)->NewGlobalRef(env, qe);
        ok = phx_input.mc && phx_input.qe;
    }
    (*env)->DeleteLocalRef(env, mc);
    (*env)->DeleteLocalRef(env, lb);
    (*env)->DeleteLocalRef(env, qe);
    phx_input.state = ok ? 1 : -1;
    return ok;
}

// local ref to the Minecraft singleton's window wrapper (sQ), or 0
static jobject phx_window(Jvm *jvm) {
    JNIEnv *env = jvm->env;
    jobject mc = (*env)->GetStaticObjectField(env, phx_input.mc, phx_input.instance);
    if (!mc) return 0;
    jobject w = (*env)->GetObjectField(env, mc, phx_input.window);
    (*env)->DeleteLocalRef(env, mc);
    return w;
}

// local ref to the mouse handler (LS), or 0
static jobject phx_mouse_handler(Jvm *jvm) {
    JNIEnv *env = jvm->env;
    jobject mc = (*env)->GetStaticObjectField(env, phx_input.mc, phx_input.instance);
    if (!mc) return 0;
    jobject m = (*env)->GetObjectField(env, mc, phx_input.mouse);
    (*env)->DeleteLocalRef(env, mc);
    return m;
}

// GLFW key / mouse-button state. Mouse buttons share the same indices (0 left, 1 right,
// 2 middle); keyboard codes arrive as LWJGL2 constants and must be translated to GLFW.
static int phx_glfw_key(int k) {
    if (k >= 0x04 && k <= 0x1D) return 'A' + (k - 0x04);   // A..Z
    if (k >= 0x1E && k <= 0x27) return '0' + (k - 0x1E);   // 1..9,0
    if (k >= 0x3A && k <= 0x45) return 290 + (k - 0x3A);   // F1..F12
    if (k >= 0x59 && k <= 0x61) return 321 + (k - 0x59);   // keypad 1..9
    switch (k) {
    case 0x28: return 257;   // return
    case 0x29: return 256;   // escape
    case 0x2A: return 259;   // back
    case 0x2B: return 258;   // tab
    case 0x2C: return 32;    // space
    case 0x2D: return 45;    // minus
    case 0x2E: return 61;    // equals
    case 0x2F: return 91;    // left bracket
    case 0x30: return 93;    // right bracket
    case 0x31: return 92;    // backslash
    case 0x33: return 59;    // semicolon
    case 0x34: return 39;    // apostrophe
    case 0x35: return 96;    // grave
    case 0x36: return 44;    // comma
    case 0x37: return 46;    // period
    case 0x38: return 47;    // slash
    case 0x39: return 280;   // caps lock
    case 0x46: return 283;   // print screen
    case 0x47: return 281;   // scroll lock
    case 0x48: return 284;   // pause
    case 0x49: return 260;   // insert
    case 0x4A: return 268;   // home
    case 0x4B: return 266;   // page up
    case 0x4C: return 261;   // delete
    case 0x4D: return 269;   // end
    case 0x4E: return 267;   // page down
    case 0x4F: return 262;   // right
    case 0x50: return 263;   // left
    case 0x51: return 264;   // down
    case 0x52: return 265;   // up
    case 0x53: return 282;   // num lock
    case 0x54: return 331;   // keypad divide
    case 0x55: return 332;   // keypad multiply
    case 0x56: return 333;   // keypad subtract
    case 0x57: return 334;   // keypad add
    case 0x58: return 335;   // keypad enter
    case 0x62: return 320;   // keypad 0
    case 0x63: return 330;   // keypad decimal
    case 0x65: return 348;   // application
    case 0x67: return 336;   // keypad equals
    case 0xE0: return 341;   // left control
    case 0xE1: return 340;   // left shift
    case 0xE2: return 342;   // left alt
    case 0xE3: return 343;   // left super
    case 0xE4: return 345;   // right control
    case 0xE5: return 344;   // right shift
    case 0xE6: return 346;   // right alt
    case 0xE7: return 347;   // right super
    }
    return k;   // unknown: assume it is already a GLFW code
}

static bool phx_key_down(Jvm *jvm, int code, bool mouse) {
    if (!phx_input_init(jvm)) return false;
    JNIEnv *env = jvm->env;
    jobject w = phx_window(jvm);
    if (!w) return false;
    jboolean r = (*env)->CallStaticBooleanMethod(env, phx_input.qe,
                                                 mouse ? phx_input.button_down : phx_input.key_down,
                                                 w, mouse ? code : phx_glfw_key(code));
    (*env)->DeleteLocalRef(env, w);
    return r != 0;
}

// ---- Phoenix (variant 2) KeyBinding bridge ----
// Phoenix KeyBinding (Us) keeps the effective binding in field d (qV$a); the numeric code is
// qV$a.mw and qV$a.a() returns the qV$b kind (b = keyboard, c = scancode, d = mouse).
// Vanilla KeyBinding.keyCode encodes mouse buttons as -100 + button.
struct PhxBindings {
    int state;
    jfieldID ub_key;                 // Us.d : LqV$a;
    jfieldID qea_code;               // qV$a.mw : I
    jmethodID qea_type;              // qV$a.a()LqV$b;
    jclass qeb;                      // global ref qV$b
    jfieldID qeb_key, qeb_scancode, qeb_mouse;
};
static PhxBindings phx_bindings;

static int phx_bindings_init(Jvm *jvm) {
    if (phx_bindings.state) return phx_bindings.state > 0;
    JNIEnv *env = jvm->env;
    jclass ub = phx_load_class(jvm, "hgc");
    jclass qea = phx_load_class(jvm, "PYd$uMf");
    jclass qeb = phx_load_class(jvm, "PYd$Hyg");
    int ok = ub && qea && qeb;
    if (ok) {
        phx_bindings.ub_key = (*env)->GetFieldID(env, ub, "pTf", "LPYd$uMf;");
        phx_bindings.qea_code = (*env)->GetFieldID(env, qea, "sZk", "I");
        phx_bindings.qea_type = (*env)->GetMethodID(env, qea, "uMf", "()LPYd$Hyg;");
        phx_bindings.qeb_key = (*env)->GetStaticFieldID(env, qeb, "Hyg", "LPYd$Hyg;");
        phx_bindings.qeb_scancode = (*env)->GetStaticFieldID(env, qeb, "wxd", "LPYd$Hyg;");
        phx_bindings.qeb_mouse = (*env)->GetStaticFieldID(env, qeb, "pTf", "LPYd$Hyg;");
        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); ok = 0; }
        ok = ok && phx_bindings.ub_key && phx_bindings.qea_code && phx_bindings.qea_type &&
             phx_bindings.qeb_key && phx_bindings.qeb_scancode && phx_bindings.qeb_mouse;
    }
    if (ok) phx_bindings.qeb = (jclass)(*env)->NewGlobalRef(env, qeb);
    if (ub) (*env)->DeleteLocalRef(env, ub);
    if (qea) (*env)->DeleteLocalRef(env, qea);
    if (qeb) (*env)->DeleteLocalRef(env, qeb);
    phx_bindings.state = (ok && phx_bindings.qeb) ? 1 : -1;
    { static int logged; if (!logged++) slinky_logf("phxbind: init state=%d", phx_bindings.state); }
    return phx_bindings.state > 0;
}

// kind: 0 keyboard, 1 scancode, 2 mouse; returns -1 on failure and transfers a local ref in *entry_out
static int phx_binding_kind(Jvm *jvm, jobject key_binding, jobject *entry_out) {
    *entry_out = 0;
    if (!key_binding || !phx_bindings_init(jvm)) return -1;
    JNIEnv *env = jvm->env;
    jobject entry = (*env)->GetObjectField(env, key_binding, phx_bindings.ub_key);
    if (!entry || (*env)->ExceptionCheck(env)) {
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        if (entry) (*env)->DeleteLocalRef(env, entry);
        return -1;
    }
    jobject type = (*env)->CallObjectMethod(env, entry, phx_bindings.qea_type);
    int kind = 0;
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        if (type) (*env)->DeleteLocalRef(env, type);
        (*env)->DeleteLocalRef(env, entry);
        return -1;
    }
    if (type) {
        jobject k = (*env)->GetStaticObjectField(env, phx_bindings.qeb, phx_bindings.qeb_key);
        jobject s = (*env)->GetStaticObjectField(env, phx_bindings.qeb, phx_bindings.qeb_scancode);
        jobject m = (*env)->GetStaticObjectField(env, phx_bindings.qeb, phx_bindings.qeb_mouse);
        if ((*env)->IsSameObject(env, type, m)) kind = 2;
        else if ((*env)->IsSameObject(env, type, s)) kind = 1;
        if (k) (*env)->DeleteLocalRef(env, k);
        if (s) (*env)->DeleteLocalRef(env, s);
        if (m) (*env)->DeleteLocalRef(env, m);
        (*env)->DeleteLocalRef(env, type);
    }
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        (*env)->DeleteLocalRef(env, entry);
        return -1;
    }
    *entry_out = entry;
    return kind;
}

static int phx_binding_code(Jvm *jvm, jobject key_binding) {
    jobject entry = 0;
    int kind = phx_binding_kind(jvm, key_binding, &entry);
    if (kind < 0) return 0;
    JNIEnv *env = jvm->env;
    jint code = (*env)->GetIntField(env, entry, phx_bindings.qea_code);
    (*env)->DeleteLocalRef(env, entry);
    if (kind == 2) return -100 + (int)code;   // vanilla mouse encoding: -100 left, -99 right, ...
    return (int)code;
}

static bool phx_binding_held(Jvm *jvm, jobject key_binding) {
    jobject entry = 0;
    int kind = phx_binding_kind(jvm, key_binding, &entry);
    if (kind < 0) return false;
    JNIEnv *env = jvm->env;
    jint code = (*env)->GetIntField(env, entry, phx_bindings.qea_code);
    (*env)->DeleteLocalRef(env, entry);
    if (kind == 1) return false;   // scancode bindings are not resolved
    if (!phx_input_init(jvm)) return false;
    jobject w = phx_window(jvm);
    if (!w) return false;
    // Pass the binding's native GLFW code straight to qE (no LWJGL translation).
    jboolean r = (*env)->CallStaticBooleanMethod(env, phx_input.qe,
            kind == 2 ? phx_input.button_down : phx_input.key_down, w, code);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); r = 0; }
    (*env)->DeleteLocalRef(env, w);
    return r != 0;
}

extern "C" jint java_get_game_settings_third_person_view(Jvm *jvm, void *game_settings) {
    return JCALL(jvm, GetIntField, game_settings, ids->GameSettings_thirdPersonView);
}

extern "C" void java_set_game_settings_third_person_view(Jvm *jvm, void *game_settings, int value) {
    JCALL(jvm, SetIntField, game_settings, ids->GameSettings_thirdPersonView, value);
}

extern "C" jint java_get_key_binding_press_time(Jvm *jvm, void *key_binding) {
    return JCALL(jvm, GetIntField, key_binding, ids->KeyBinding_pressTime);
}

extern "C" void java_set_key_binding_press_time(Jvm *jvm, void *key_binding, int value) {
    JCALL(jvm, SetIntField, key_binding, ids->KeyBinding_pressTime, value);
}

extern "C" jint get_event_key(Jvm *jvm, void *key_binding) {
    if (!key_binding) return 0;
    if (jvm->ids->variant == 2) return phx_binding_code(jvm, key_binding);
    return JCALL(jvm, GetIntField, key_binding, ids->KeyBinding_keyCode);
}

extern "C" bool is_key_down(Jvm *jvm, void *key_binding) {
    return JCALLN(jvm, GetBooleanField, key_binding, ids->KeyBinding_pressed) != 0;
}

extern "C" void java_set_key_binding_pressed(Jvm *jvm, void *key_binding, unsigned char value) {
    JCALL(jvm, SetBooleanField, key_binding, ids->KeyBinding_pressed, value);
}

extern "C" bool java_call_static_keyboard_is_key_down(Jvm *jvm, int keyboard) {
    if (jvm->ids->variant == 2) return phx_key_down(jvm, keyboard, false);   // Phoenix: glfwGetKey
    if (!jvm->ids->Keyboard || !jvm->ids->Keyboard_isKeyDown) return false;
    return JCALLN(jvm, CallStaticBooleanMethod, ids->Keyboard, ids->Keyboard_isKeyDown, keyboard) != 0;
}

extern "C" bool java_call_static_mouse_is_button_down(Jvm *jvm, int mouse) {
    if (jvm->ids->variant == 2) return phx_key_down(jvm, mouse, true);   // Phoenix: glfwGetMouseButton
    if (!jvm->ids->Mouse || !jvm->ids->Mouse_isButtonDown) return false;
    return JCALLN(jvm, CallStaticBooleanMethod, ids->Mouse, ids->Mouse_isButtonDown, mouse) != 0;
}

extern "C" jfloat get_partial_ticks(Jvm *jvm, void *timer) {
    if (!timer || !jvm->ids->Timer_renderPartialTicks) return 0.0f;
    return JCALL(jvm, GetFloatField, timer, jvm->ids->Timer_renderPartialTicks);
}

// Phoenix Timer (aiv): tG = renderPartialTicks, tH = elapsed ticks this frame (per-frame delta),
// tI = milliseconds per tick (final, 50.0 for 20 TPS). There is no vanilla mutable timerSpeed field:
// tH is overwritten by aiv.j() every frame, so writing it never changes game speed. Keep the
// OpenSlinky timer speed multiplier here and apply it through tI = base / speed.
static float phx_timer_speed_value = 1.0f;
static float phx_timer_base_ms_per_tick = 0.0f;

extern "C" jfloat java_get_timer_timer_speed(Jvm *jvm, void *timer) {
    if (jvm->ids->variant == 2) return phx_timer_speed_value;
    if (!timer || !jvm->ids->Timer_timerSpeed) return 0.0f;
    return JCALL(jvm, GetFloatField, timer, jvm->ids->Timer_timerSpeed);
}

extern "C" void java_set_timer_timer_speed(Jvm *jvm, void *timer, float value) {
    if (jvm->ids->variant == 2) {
        phx_timer_speed_value = value;
        if (!timer || !jvm->ids->Timer_elapsedPartialTicks) return;   // Phoenix tI
        if (!(phx_timer_base_ms_per_tick > 0.0f)) {
            float base = JCALL(jvm, GetFloatField, timer, jvm->ids->Timer_elapsedPartialTicks);
            phx_timer_base_ms_per_tick = base > 0.0f ? base : 50.0f;
        }
        float ms_per_tick = value > 0.0f ? phx_timer_base_ms_per_tick / value : 1.0e9f;
        JCALL(jvm, SetFloatField, timer, jvm->ids->Timer_elapsedPartialTicks, ms_per_tick);
        return;
    }
    if (!timer || !jvm->ids->Timer_timerSpeed) return;
    JCALL(jvm, SetFloatField, timer, jvm->ids->Timer_timerSpeed, value);
}

extern "C" jfloat java_get_timer_elapsed_partial_ticks(Jvm *jvm, void *timer) {
    if (!timer || !jvm->ids->Timer_elapsedPartialTicks) return 0.0f;
    return JCALL(jvm, GetFloatField, timer, jvm->ids->Timer_elapsedPartialTicks);
}

extern "C" void java_set_timer_elapsed_partial_ticks(Jvm *jvm, void *timer, float value) {
    if (!timer || !jvm->ids->Timer_elapsedPartialTicks) return;
    JCALL(jvm, SetFloatField, timer, jvm->ids->Timer_elapsedPartialTicks, value);
}

// ---- Phoenix CPS HUD click counters (bC) ----
// Phoenix's CPS HUD reads timestamps of the last second from the singleton bC (bC.r() left,
// bC.s() right). Clicks are normally recorded from the mouse-button handler (bz = button state,
// bC.a(bz) enqueues when bz.X() is true), so clicks queued by Fast Place via the key-binding
// press counter never reach the HUD. Record those right clicks explicitly.
struct PhxCps {
    int state;
    jclass bb;           // bC
    jclass by;           // bz
    jmethodID instance;  // bC.a()LbC;
    jmethodID add;       // bC.a(Lbz;)V
    jmethodID ctor;      // bz.<init>()V
    jmethodID set;       // bz.a(IZ)Lbz;
    jmethodID left;      // bC.r()I
    jmethodID right;     // bC.s()I
};
static PhxCps phx_cps;

static int phx_cps_init(Jvm *jvm) {
    if (phx_cps.state) return phx_cps.state > 0;
    JNIEnv *env = jvm->env;
    jclass bb = phx_load_class(jvm, "JRl");
    jclass by = phx_load_class(jvm, "iQh");
    int ok = bb && by;
    if (ok) {
        phx_cps.instance = (*env)->GetStaticMethodID(env, bb, "uMf", "()LJRl;");
        phx_cps.add      = (*env)->GetMethodID(env, bb, "uMf", "(LiQh;)V");
        phx_cps.left     = (*env)->GetMethodID(env, bb, "Csm", "()I");
        phx_cps.right    = (*env)->GetMethodID(env, bb, "Txg", "()I");
        phx_cps.ctor     = (*env)->GetMethodID(env, by, "<init>", "()V");
        phx_cps.set      = (*env)->GetMethodID(env, by, "uMf", "(IZ)LiQh;");
        ok = phx_cps.instance && phx_cps.add && phx_cps.left && phx_cps.right &&
             phx_cps.ctor && phx_cps.set;
    }
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); ok = 0; }
    if (ok) {
        phx_cps.bb = (jclass)(*env)->NewGlobalRef(env, bb);
        phx_cps.by = (jclass)(*env)->NewGlobalRef(env, by);
        ok = phx_cps.bb && phx_cps.by;
    }
    if (bb) (*env)->DeleteLocalRef(env, bb);
    if (by) (*env)->DeleteLocalRef(env, by);
    phx_cps.state = ok ? 1 : -1;
    { static int logged; if (!logged++) slinky_logf("phxcps: init state=%d", phx_cps.state); }
    return ok;
}

// button: 0 = left, 1 = right
extern "C" void phx_cps_record_click(Jvm *jvm, int button) {
    if (!jvm || jvm->ids->variant != 2) return;
    if (!phx_cps_init(jvm)) return;
    JNIEnv *env = jvm->env;
    jobject stats = (*env)->CallStaticObjectMethod(env, phx_cps.bb, phx_cps.instance);
    if (!stats) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); return; }
    jobject ev = (*env)->NewObject(env, phx_cps.by, phx_cps.ctor);
    if (ev) {
        (*env)->CallObjectMethod(env, ev, phx_cps.set, button ? 1 : 0, (jboolean)1);
        (*env)->CallVoidMethod(env, stats, phx_cps.add, ev);
        (*env)->DeleteLocalRef(env, ev);
    }
    (*env)->DeleteLocalRef(env, stats);
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
}

extern "C" void phx_cps_counts(Jvm *jvm, int *left, int *right) {
    if (left) *left = 0;
    if (right) *right = 0;
    if (!jvm || jvm->ids->variant != 2) return;
    if (!phx_cps_init(jvm)) return;
    JNIEnv *env = jvm->env;
    jobject stats = (*env)->CallStaticObjectMethod(env, phx_cps.bb, phx_cps.instance);
    if (!stats) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); return; }
    if (left) *left = (*env)->CallIntMethod(env, stats, phx_cps.left);
    if (right) *right = (*env)->CallIntMethod(env, stats, phx_cps.right);
    (*env)->DeleteLocalRef(env, stats);
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
}

extern "C" jint java_get_inventory_player_current_item(Jvm *jvm, void *inventory_player) {
    return JCALL(jvm, GetIntField, inventory_player, ids->InventoryPlayer_currentItem);
}

extern "C" void java_set_inventory_player_current_item(Jvm *jvm, void *inventory_player, int value) {
    JCALL(jvm, SetIntField, inventory_player, ids->InventoryPlayer_currentItem, value);
}

extern "C" jobject java_get_inventory_player_main_inventory(Jvm *jvm, void *inventory_player) {
    return JCALL(jvm, GetObjectField, inventory_player, ids->InventoryPlayer_mainInventory);
}

extern "C" jobject java_get_inventory_player_item_stack(Jvm *jvm, void *inventory_player) {
    return JCALL(jvm, GetObjectField, inventory_player, ids->InventoryPlayer_itemStack);
}

extern "C" jobject java_get_gui_container_the_slot(Jvm *jvm, void *gui_container) {
    return JCALL(jvm, GetObjectField, gui_container, ids->GuiContainer_theSlot);
}

extern "C" bool java_jni_is_instance_of_gui_inventory(Jvm *jvm, void *candidate) {
    if (!jvm->ids->GuiInventory) return false;
    return JCALLN(jvm, IsInstanceOf, candidate, ids->GuiInventory) != 0;
}

extern "C" bool java_jni_is_instance_of_gui_chest(Jvm *jvm, void *candidate) {
    if (!jvm->ids->GuiChest) return false;
    return JCALLN(jvm, IsInstanceOf, candidate, ids->GuiChest) != 0;
}

extern "C" jobject java_get_gui_chest_lower_chest_inventory(Jvm *jvm, void *gui_chest) {
    if (!jvm->ids->GuiChest_lowerChestInventory) return nullptr;
    return JCALL(jvm, GetObjectField, gui_chest, ids->GuiChest_lowerChestInventory);
}

extern "C" jint java_call_static_item_get_id_from_item(Jvm *jvm, void *item) {
    return JCALLN(jvm, CallStaticIntMethod, ids->Item, ids->Item_getIdFromItem, item);
}

extern "C" jfloat java_call_item_stack_get_str_vs_block(Jvm *jvm, void *item_stack, void *value) {
    return JCALLN(jvm, CallFloatMethod, item_stack, ids->ItemStack_getStrVsBlock, value);
}

extern "C" jint java_get_item_stack_stack_size(Jvm *jvm, void *item_stack) {
    return JCALL(jvm, GetIntField, item_stack, ids->ItemStack_stackSize);
}

extern "C" jint java_get_item_stack_metadata(Jvm *jvm, void *item_stack) {
    return JCALL(jvm, GetIntField, item_stack, ids->ItemStack_metadata);
}

extern "C" jobject java_get_net_handler_play_client(Jvm *jvm, void *net_handler_play_client) {
    return JCALL(jvm, GetObjectField, net_handler_play_client, ids->NetHandlerPlayClient_playerInfoMap);
}

extern "C" jobject java_get_net_handler_play_client_net_manager(Jvm *jvm, void *net_handler_play_client) {
    return JCALL(jvm, GetObjectField, net_handler_play_client, ids->NetHandlerPlayClient_netManager);
}

extern "C" jobject java_get_network_manager(Jvm *jvm, void *network_manager) {
    return JCALL(jvm, GetObjectField, network_manager, ids->NetworkManager_Lio_netty_channel_Channel_);
}

extern "C" void send_packet(Jvm *jvm, void *a1, void *value) {
    if (!jvm->ids->NetworkManager_sendPacket) return;
    JCALLN(jvm, CallVoidMethod, a1, ids->NetworkManager_sendPacket, value);
}

extern "C" bool keyboard_has_next(Jvm *jvm) {
    if (!jvm->ids->Keyboard || !jvm->ids->Keyboard_next) return false;
    return JCALLN(jvm, CallStaticBooleanMethod, ids->Keyboard, ids->Keyboard_next) != 0;
}

extern "C" bool keyboard_can_repeat(Jvm *jvm) {
    if (!jvm->ids->Keyboard || !jvm->ids->Keyboard_getEventKeyState) return false;
    return JCALLN(jvm, CallStaticBooleanMethod, ids->Keyboard, ids->Keyboard_getEventKeyState) != 0;
}

extern "C" jint keyboard_next_key(Jvm *jvm) {
    if (!jvm->ids->Keyboard || !jvm->ids->Keyboard_getEventKey) return 0;
    return JCALLN(jvm, CallStaticIntMethod, ids->Keyboard, ids->Keyboard_getEventKey);
}

extern "C" bool java_call_static_mouse_is_grabbed(Jvm *jvm) {
    if (jvm->ids->variant == 2) {   // Phoenix: qO.gN() (the GLFW cursor-disabled flag)
        if (!phx_input_init(jvm)) return false;
        JNIEnv *env = jvm->env;
        jobject m = phx_mouse_handler(jvm);
        if (!m) return false;
        jboolean r = (*env)->CallBooleanMethod(env, m, phx_input.grabbed);
        (*env)->DeleteLocalRef(env, m);
        { static int n; if (n++ < 10) slinky_logf("phxinput: is_grabbed=%d", (int)r); }
        return r != 0;
    }
    if (!jvm->ids->Mouse || !jvm->ids->Mouse_isGrabbed) return false;
    return JCALLN(jvm, CallStaticBooleanMethod, ids->Mouse, ids->Mouse_isGrabbed) != 0;
}

extern "C" bool keyboard_has_events(Jvm *jvm) {
    if (!jvm->ids->Mouse || !jvm->ids->Mouse_next) return false;
    return JCALLN(jvm, CallStaticBooleanMethod, ids->Mouse, ids->Mouse_next) != 0;
}

extern "C" jobject java_call_item_stack_get_item(Jvm *jvm, void *item_stack) {
    return JCALLN(jvm, CallObjectMethod, item_stack, ids->ItemStack_getItem);
}

extern "C" jobject java_call_item_stack_get_enchantment_tag_list(Jvm *jvm, void *item_stack) {
    return JCALLN(jvm, CallObjectMethod, item_stack, ids->ItemStack_getEnchantmentTagList);
}

extern "C" jint java_call_item_stack_get_max_stack_size(Jvm *jvm, void *item_stack) {
    return JCALLN(jvm, CallIntMethod, item_stack, ids->ItemStack_getMaxStackSize);
}

extern "C" bool java_call_item_stack_has_display_name(Jvm *jvm, void *item_stack) {
    return JCALLN(jvm, CallBooleanMethod, item_stack, ids->ItemStack_hasDisplayName) != 0;
}

extern "C" Vec3 java_get_vec3_x_coord(Jvm *jvm, jobject vec3) {
    double x = JCALLN(jvm, GetDoubleField, vec3, ids->Vec3_xCoord);
    double y = JCALLN(jvm, GetDoubleField, vec3, ids->Vec3_yCoord);
    double z = JCALLN(jvm, GetDoubleField, vec3, ids->Vec3_zCoord);
    Vec3 r = vec3_make(x, y, z);
    asm volatile("");
    return r;
}

extern "C" jobject java_get_game_settings_sneak_key(Jvm *jvm, jobject game_settings) {
    jobject object = JCALLN(jvm, GetObjectField, game_settings, ids->GameSettings_keyBindings);
    return JCALL(jvm, GetObjectArrayElement, (jobjectArray)object, 7);
}

extern "C" jobject get_held_item(Jvm *jvm, jobject object) {
    jobject a = JCALLN(jvm, GetObjectField, object, ids->GameSettings_keyBindings);
    return JCALL(jvm, GetObjectArrayElement, (jobjectArray)a, 6);
}

extern "C" jobject java_get_game_settings_forward_key(Jvm *jvm, jobject game_settings) {
    jobject object = JCALLN(jvm, GetObjectField, game_settings, ids->GameSettings_keyBindings);
    return JCALL(jvm, GetObjectArrayElement, (jobjectArray)object, 2);
}

extern "C" jobject java_get_game_settings_back_key(Jvm *jvm, jobject game_settings) {
    jobject object = JCALLN(jvm, GetObjectField, game_settings, ids->GameSettings_keyBindings);
    return JCALL(jvm, GetObjectArrayElement, (jobjectArray)object, 4);
}

extern "C" jobject java_get_game_settings_left_key(Jvm *jvm, jobject game_settings) {
    jobject object = JCALLN(jvm, GetObjectField, game_settings, ids->GameSettings_keyBindings);
    return JCALL(jvm, GetObjectArrayElement, (jobjectArray)object, 3);
}

extern "C" jobject java_get_game_settings_right_key(Jvm *jvm, jobject game_settings) {
    jobject object = JCALLN(jvm, GetObjectField, game_settings, ids->GameSettings_keyBindings);
    return JCALL(jvm, GetObjectArrayElement, (jobjectArray)object, 5);
}

extern "C" jobject java_get_game_settings_attack_key(Jvm *jvm, jobject game_settings) {
    jobject object = JCALLN(jvm, GetObjectField, game_settings, ids->GameSettings_keyBindings);
    return JCALL(jvm, GetObjectArrayElement, (jobjectArray)object, 0);
}

// ---- hand-written
struct Box { Vec3 lo, hi; };
FN(Box, aabb_make, (const Vec3 *lo, const Vec3 *hi));
FN(bool, java_call_static_keyboard_is_key_down, (Jvm *j, int key));     // Keyboard.isKeyDown
FN(bool, java_call_static_mouse_is_button_down, (Jvm *j, int button));  // Mouse.isButtonDown

extern "C" jobject java_get_game_settings_key_17_or_8(Jvm *jvm, jobject game_settings) {
    jobject object = JCALLN(jvm, GetObjectField, game_settings, (jfieldID)ids->GameSettings_keyBindings);
    return JCALL(jvm, GetObjectArrayElement, (jobjectArray)object, (ids->variant == 0) * 9 + 8);
}
extern "C" jobject get_game_screen(Jvm *jvm, jobject object) {
    jobject a = JCALLN(jvm, GetObjectField, object, (jfieldID)ids->GameSettings_keyBindings);
    return JCALL(jvm, GetObjectArrayElement, (jobjectArray)a, ids->variant == 0 ? 9 : 10);
}
extern "C" void java_increment_key_binding_press_time(Jvm *jvm, jobject key_binding) {
    jint v = JCALLN(jvm, GetIntField, key_binding, (jfieldID)ids->KeyBinding_pressTime);
    JCALL(jvm, SetIntField, key_binding, (jfieldID)ids->KeyBinding_pressTime, v + 1);
}
// key binding pressed: negative codes are mouse buttons (code + 100)
extern "C" bool java_get_key_binding_key_code(Jvm *jvm, jobject key_binding) {
    if (!key_binding) return false;
    if (jvm->ids->variant == 2) return phx_binding_held(jvm, key_binding);
    jint keyboard = JCALLN(jvm, GetIntField, key_binding, (jfieldID)ids->KeyBinding_keyCode);
    if (keyboard < 0) return java_call_static_mouse_is_button_down(jvm, keyboard + 100);
    if ((unsigned)keyboard <= 0x100) return java_call_static_keyboard_is_key_down(jvm, keyboard);
    return false;
}
extern "C" jobject java_new_vec3_init(Jvm *jvm, Vec3 v) {
    return JCALL2(jvm, NewObject, (jclass)ids->Vec3, (jmethodID)ids->Vec3__init_, v.x, v.y, v.z);
}
extern "C" jobject java_new_axis_aligned_bb_init(Jvm *jvm, Box b) {
    return JCALL2(jvm, NewObject, (jclass)ids->AxisAlignedBB, (jmethodID)ids->AxisAlignedBB__init_,
                             b.lo.x, b.lo.y, b.lo.z, b.hi.x, b.hi.y, b.hi.z);
}
extern "C" Box java_get_axis_aligned_bb_min_x(Jvm *jvm, jobject axis_aligned_bb) {
    double x = JCALLN(jvm, GetDoubleField, axis_aligned_bb, (jfieldID)ids->AxisAlignedBB_minX);
    double y = JCALLN(jvm, GetDoubleField, axis_aligned_bb, (jfieldID)ids->AxisAlignedBB_minY);
    double z = JCALLN(jvm, GetDoubleField, axis_aligned_bb, (jfieldID)ids->AxisAlignedBB_minZ);
    Vec3 lo = vec3_make(x, y, z);
    x = JCALLN(jvm, GetDoubleField, axis_aligned_bb, (jfieldID)ids->AxisAlignedBB_maxX);
    y = JCALLN(jvm, GetDoubleField, axis_aligned_bb, (jfieldID)ids->AxisAlignedBB_maxY);
    z = JCALLN(jvm, GetDoubleField, axis_aligned_bb, (jfieldID)ids->AxisAlignedBB_maxZ);
    Vec3 hi = vec3_make(x, y, z);
    Box r = aabb_make(&lo, &hi);

    return r;
}
extern "C" void java_call_static_mouse_set_grabbed(Jvm *jvm, bool grab) {
    if (jvm->ids->variant == 2) {   // Phoenix: qO.jM() grabs; release without recentring the cursor
        if (!phx_input_init(jvm)) return;
        JNIEnv *env = jvm->env;
        jobject m = phx_mouse_handler(jvm);
        if (!m) { slinky_logf("phxinput: set_grabbed %d no handler", grab); return; }
        if (grab) {
            (*env)->CallVoidMethod(env, m, phx_input.grab);
        } else if ((*env)->GetBooleanField(env, m, phx_input.grabbed_flag)) {
            // qO.jN() would also move the cursor to the window centre. The GUI calls this every
            // tick while open, so keep the stored (s, t) position instead: clear the flag and put
            // GLFW back into CURSOR_NORMAL at the current position.
            jobject w = phx_window(jvm);
            if (w) {
                jdouble sx = (*env)->GetDoubleField(env, m, phx_input.posx);
                jdouble sy = (*env)->GetDoubleField(env, m, phx_input.posy);
                (*env)->SetBooleanField(env, m, phx_input.grabbed_flag, 0);
                (*env)->CallStaticVoidMethod(env, phx_input.qe, phx_input.cursor_mode, w, 212993, sx, sy);
                (*env)->DeleteLocalRef(env, w);
            }
        }
        (*env)->DeleteLocalRef(env, m);
        { static int n; if (n++ < 10) slinky_logf("phxinput: set_grabbed %d", grab); }
        return;
    }
    if (!jvm->ids->Mouse || !jvm->ids->Mouse_setGrabbed) return;
    JCALL2(jvm, CallStaticVoidMethod, (jclass)ids->Mouse, (jmethodID)ids->Mouse_setGrabbed, grab);
}
extern "C" void java_call_static_mouse_set_cursor_position(Jvm *jvm, int x, int y) {
    if (jvm->ids->variant == 2) {   // Phoenix: same as qO.jN's tail: store s/t, glfwSetCursorPos
        if (!phx_input_init(jvm)) return;
        JNIEnv *env = jvm->env;
        jobject m = phx_mouse_handler(jvm);
        jobject w = phx_window(jvm);
        if (!m || !w) {
            if (m) (*env)->DeleteLocalRef(env, m);
            if (w) (*env)->DeleteLocalRef(env, w);
            return;
        }
        jboolean grabbed = (*env)->CallBooleanMethod(env, m, phx_input.grabbed);
        (*env)->SetDoubleField(env, m, phx_input.posx, (jdouble)x);
        (*env)->SetDoubleField(env, m, phx_input.posy, (jdouble)y);
        (*env)->CallStaticVoidMethod(env, phx_input.qe, phx_input.cursor_mode, w,
                                     grabbed ? 212995 : 212993, (jdouble)x, (jdouble)y);
        (*env)->DeleteLocalRef(env, m);
        (*env)->DeleteLocalRef(env, w);
        return;
    }
    if (!jvm->ids->Mouse || !jvm->ids->Mouse_setCursorPosition) return;
    JCALL2(jvm, CallStaticVoidMethod, (jclass)ids->Mouse, (jmethodID)ids->Mouse_setCursorPosition, x, y);
}
extern "C" void keyboard_send_key(Jvm *jvm, jobject object, unsigned short c, int k) {
    if (!object || !jvm->ids->GuiScreen_keyTyped) return;   // Phoenix GuiScreen has no keyTyped
    JCALL1(jvm, CallVoidMethod, object, (jmethodID)ids->GuiScreen_keyTyped, (int)c, k);
}
extern "C" void java_gui_container_handle_mouse_click(Jvm *jvm, jobject object, int a, int b, int c) {
    JNI(jvm)->CallVoidMethod(jvm->env, object, (jmethodID)jvm->ids->GuiContainer_handleMouseClick, 0, a, b, c);
}
extern "C" bool java_call_static_item_stack_are_item_stack_tags_equal(Jvm *jvm, void *item_stack, void *other_object) {
    return JCALL2(jvm, CallStaticBooleanMethod, (jclass)ids->ItemStack, (jmethodID)ids->ItemStack_areItemStackTagsEqual, item_stack, other_object) != 0;
}
extern "C" void send_packet_with_id(Jvm *jvm, jobject object, void *other_object, void *b) {
    if (!jvm->ids->NetworkManager_scheduleOutboundPacket) { send_packet(jvm, object, other_object); return; }
    JNI(jvm)->CallVoidMethod(jvm->env, object, (jmethodID)jvm->ids->NetworkManager_scheduleOutboundPacket, other_object, b);
}
// newer mappings take an extra (empty) array argument
extern "C" void java_call_generic_future_listener(Jvm *jvm, jobject generic_future_listener, void *other_object) {
    if (jvm->ids->NetworkManager_scheduleOutboundPacket) {
        jobjectArray arr = JNI(jvm)->NewObjectArray(jvm->env, 0, (jclass)jvm->ids->GenericFutureListener, nullptr);
        JCALL1(jvm, CallVoidMethod, generic_future_listener, (jmethodID)ids->NetworkManager_scheduleOutboundPacket, other_object, arr);
    } else {
        JCALL1(jvm, CallVoidMethod, generic_future_listener, (jmethodID)ids->NetworkManager_sendPacket, other_object);
    }
}

// ---- JNI bridge functions found by the gap scan (no caller outside the virtualised init) ----
extern "C" jint java_get_timer_elapsed_ticks(Jvm *jvm, void *timer) {
    if (!timer || !jvm->ids->Timer_elapsedTicks) return 0;
    return JCALL(jvm, GetIntField, timer, jvm->ids->Timer_elapsedTicks);
}

extern "C" void java_jni_set_long_field_gui_container_last_click_time(Jvm *jvm, void *gui_container, long long value) {
    JCALL(jvm, SetLongField, gui_container, ids->GuiContainer_lastClickTime, (jlong)value);
}

extern "C" jobject java_call_static_item_get_item_by_id(Jvm *jvm, int item) {
    return JCALLN(jvm, CallStaticObjectMethod, ids->Item, ids->Item_getItemById, item);
}

extern "C" void java_set_item_stack_stack_size(Jvm *jvm, void *item_stack, int value) {
    JCALL(jvm, SetIntField, item_stack, ids->ItemStack_stackSize, value);
}

// ---- functions the first gap scan missed (padding / tail-jump neighbours) ----
extern "C" jobject java_new_item_stack_init(Jvm *jvm, void *item_stack) {
    return JCALLN(jvm, NewObject, ids->ItemStack, ids->ItemStack__init_, item_stack);
}