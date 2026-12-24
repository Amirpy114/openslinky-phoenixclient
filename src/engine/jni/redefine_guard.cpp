// Phoenix watchdog evasion: save and restore java.lang.Class.classRedefinedCount around RetransformClasses.
// The watchdog's class monitor (uCl) reads this field through sun.misc.Unsafe on 15 game classes and halts
// the JVM when a class count exceeds its superclass count. HotSpot increments the counter on the redefined
// class and on its subclasses, so snapshotting only the target class leaves the subclasses detectable.
#include "slinky/engine.h"
#include "slinky/jnienv.h"
#include "slinky/redefine_guard.h"

extern "C" void slinky_logf(const char *fmt, ...);

struct JvmtiT { void *fn[160]; };
typedef int (*JvmtiAllocateFn)(JvmtiT **env, long long size, unsigned char **mem);
typedef int (*JvmtiDeallocateFn)(JvmtiT **env, unsigned char *mem);
typedef int (*JvmtiGetLoadedClassesFn)(JvmtiT **env, int *count, jclass **classes);
#define JVMTI_CALL(env, idx, T) ((T)(*(JvmtiT **)(env))->fn[idx])

static jfieldID redefined_count_fid(JNIEnv *env) {
    static jfieldID fid;
    if (fid || !env) return fid;
    jclass class_cls = (*env)->FindClass(env, "java/lang/Class");
    if (!class_cls) { (*env)->ExceptionClear(env); return nullptr; }
    fid = (*env)->GetFieldID(env, class_cls, "classRedefinedCount", "I");
    if (!fid) (*env)->ExceptionClear(env);
    (*env)->DeleteLocalRef(env, class_cls);
    return fid;
}

extern "C" int phx_redef_count_get(JNIEnv *env, jclass cls) {
    if (!env || !cls) return -1;
    jfieldID fid = redefined_count_fid(env);
    if (!fid) return -1;
    return (int)(*env)->GetIntField(env, (jobject)cls, fid);
}

extern "C" void phx_redef_count_set(JNIEnv *env, jclass cls, int value) {
    if (!env || !cls || value < 0) return;
    jfieldID fid = redefined_count_fid(env);
    if (!fid) return;
    (*env)->SetIntField(env, (jobject)cls, fid, (jint)value);
}

extern "C" int phx_redef_snapshot_begin(JNIEnv *env, void *jvmti_env, PhxRedefSnapshot *snap) {
    snap->classes = nullptr;
    snap->counts = nullptr;
    snap->count = 0;
    snap->field = nullptr;
    if (!env || !jvmti_env) return -1;
    jfieldID fid = redefined_count_fid(env);
    if (!fid) return -1;
    JvmtiT **jt = (JvmtiT **)jvmti_env;
    int count = 0;
    jclass *classes = nullptr;
    int err = JVMTI_CALL(jvmti_env, 77, JvmtiGetLoadedClassesFn)(jt, &count, &classes);
    if (err || !classes || count <= 0) return -1;
    int *counts = nullptr;
    err = JVMTI_CALL(jvmti_env, 45, JvmtiAllocateFn)(jt, (long long)count * (long long)sizeof(int), (unsigned char **)&counts);
    if (err || !counts) {
        JVMTI_CALL(jvmti_env, 46, JvmtiDeallocateFn)(jt, (unsigned char *)classes);
        return -1;
    }
    for (int i = 0; i < count; i++)
        counts[i] = classes[i] ? (int)(*env)->GetIntField(env, (jobject)classes[i], fid) : -1;
    snap->classes = classes;
    snap->counts = counts;
    snap->count = count;
    snap->field = fid;
    slinky_logf("redef: snapshot %d loaded classes", count);
    return 0;
}

extern "C" void phx_redef_snapshot_restore(JNIEnv *env, PhxRedefSnapshot *snap) {
    if (!env || !snap || !snap->field || !snap->classes || !snap->counts) return;
    int changed = 0;
    for (int i = 0; i < snap->count; i++) {
        jclass cls = snap->classes[i];
        int baseline = snap->counts[i];
        if (!cls || baseline < 0) continue;
        int current = (int)(*env)->GetIntField(env, (jobject)cls, snap->field);
        if (current != baseline) {
            (*env)->SetIntField(env, (jobject)cls, snap->field, (jint)baseline);
            changed++;
        }
    }
    if (changed) slinky_logf("redef: restored %d class counters", changed);
}

extern "C" void phx_redef_snapshot_end(void *jvmti_env, PhxRedefSnapshot *snap) {
    if (!snap) return;
    JvmtiT **jt = (JvmtiT **)jvmti_env;
    if (snap->counts && jt)
        JVMTI_CALL(jvmti_env, 46, JvmtiDeallocateFn)(jt, (unsigned char *)snap->counts);
    if (snap->classes && jt)
        JVMTI_CALL(jvmti_env, 46, JvmtiDeallocateFn)(jt, (unsigned char *)snap->classes);
    snap->classes = nullptr;
    snap->counts = nullptr;
    snap->count = 0;
    snap->field = nullptr;
}
