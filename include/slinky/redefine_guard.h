// Keep java.lang.Class.classRedefinedCount stable across our JVMTI retransforms.
// Phoenix's watchdog (uCl) polls this counter on the game classes and halts the JVM when it changes.
// Redefining a class also bumps the counter of its subclasses, so a full snapshot of every loaded class is
// taken through JVMTI GetLoadedClasses and restored after each RetransformClasses call.
#pragma once
#include "slinky/jnienv.h"
struct PhxRedefSnapshot {
    jclass *classes;
    int *counts;
    int count;
    jfieldID field;
};
extern "C" int phx_redef_count_get(JNIEnv *env, jclass cls);
extern "C" void phx_redef_count_set(JNIEnv *env, jclass cls, int value);
extern "C" int phx_redef_snapshot_begin(JNIEnv *env, void *jvmti_env, PhxRedefSnapshot *snap);
extern "C" void phx_redef_snapshot_restore(JNIEnv *env, PhxRedefSnapshot *snap);
extern "C" void phx_redef_snapshot_end(void *jvmti_env, PhxRedefSnapshot *snap);
