#include <android/log.h>
#include <dlfcn.h>
#include <jni.h>
#include <link.h>
#include <pthread.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

#define TAG "LelinkNativeVerify"
/** DTP9733 无 Frida 时：logcat \| grep P0_GOLDEN */
#define P0_TAG "P0_GOLDEN"
#define LIBLELINK_NAME "libhpplay_liblelink.so"
#define LIBSRT_NAME "libsrt.so"
/** IDA 真 VA（ELF vaddr）；Ghidra 标签 +0x10000 为误标（见 porting.md §0）。 */
#define LELINK_SIGNATURE_PLAIN_OFF 0x304f5cu
#define LELINK_VERIFY_TYPE4_OFF 0x3078d4u
#define LELINK_HANDSHAKE_IDENTITY_OFF 0x30769cu
#define LELINK_LAYOUT_EXTRACT_OFF 0x307884u
/** Ed25519 keygen：2FF4B0(pub32, priv64, seed32)；priv=SHA512(seed) 钳位。 */
#define LELINK_ED25519_KEYGEN_OFF 0x2ff4b0u
/** X25519-style：305394(out32, scalar32, point32|nullptr=base)。 */
#define LELINK_CURVE_OFF 0x305394u
/** Ed25519 verify：305024(sig64, msg, len, pub32) → bool。 */
#define LELINK_ED25519_VERIFY_OFF 0x305024u
/** KDF：3075D8(ikm, ikmLen, label, labelLen, out, outLen)。 */
#define LELINK_KDF_OFF 0x3075d8u
#define LELINK_AES_NEW_OFF 0x2f8188u
#define LELINK_AES_SETKEY_OFF 0x2f8f68u
#define LELINK_AES_CRYPT_OFF 0x2f9108u
#define LELINK_AES_FREE_OFF 0x2f819eu
/** FUN_0031406e(layout, param_3)：128B session 布局，非 0x40。 */
#define LELINK_LAYOUT_LEN 0x80

namespace {

uintptr_t g_liblelink_base = 0;
void *g_liblelink_handle = nullptr;

/** arm32 库为 Thumb；经函数指针调用须置 LSB=1，否则 SIGILL。 */
/**
 * 官方 shake session（calloc 0x238）：
 *   +0x00..+0x3f = Ed25519 priv64（scalar‖nonce）
 *   +0x40..+0x5f = Ed25519 pub32   ← 3078D4 的 304F5C a4
 *   +0x60..+0x7f = peer ECDH pub   ← 30769C memcmp
 *   +0x80..      = ourSalt 等
 *   +0xc0/+0x100 = 30769C 写入（ephemeral pub / IKM）；禁止再覆盖 +0x100
 *   +0x120       = flag（30769C 置 1）
 */
using lelink_signature_plain_fn = void (*)(void *out64, void *layout128, int len, void *arg4,
                                              void *arg5);
using lelink_verify_type4_fn = int (*)(void *session, void *out64);
/** 30769C(session, proof64, peerPub)：写 +0xe0←proof[0:32]、+0xc0/+0x100、+0x120=1。 */
using lelink_handshake_identity_fn = int (*)(void *session, void *proof64, void *peerPub);
using lelink_layout_extract_fn = int (*)(void *session, void *out32);
/** 2FF4B0(pub_out32, priv_out64, seed32) */
using lelink_ed25519_keygen_fn = void (*)(void *pub32, void *priv64, void *seed32);
using lelink_curve_fn = void (*)(void *out32, void *scalar32, void *point32);
using lelink_ed25519_verify_fn = int (*)(void *sig64, void *msg, int len, void *pub32);
using lelink_kdf_fn = int (*)(void *ikm, int ikmLen, void *label, int labelLen, void *out,
                              int outLen);
using lelink_aes_new_fn = void *(*)();
using lelink_aes_setkey_fn = void (*)(void *ctx, void *key, unsigned keyBits);
using lelink_aes_crypt_fn = int (*)(void *ctx, int mode, int len, void *iv, void *in, void *out);
using lelink_aes_free_fn = void (*)(void *ctx);

static uintptr_t thumb_addr(uintptr_t base, uintptr_t offset) {
    return base + offset + 1u;
}

/** Ed25519 群阶 L（小端）。 */
static const uint8_t ED25519_L[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2,
        0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
};

/**
 * XEdDSA 符号位归一：手机侧 mont→ed 通常固定 sign=0。
 * 若 2FF4B0 得到的 edPub 符号位为 1，清掉并把标量改为 L-a（x_pk 的 u 坐标不变）。
 */
static void xed25519_normalize(uint8_t edPub[32], uint8_t priv64[64]) {
    if ((edPub[31] & 0x80u) == 0) return;
    edPub[31] = static_cast<uint8_t>(edPub[31] & 0x7fu);
    unsigned borrow = 0;
    for (int i = 0; i < 32; i++) {
        unsigned sub = static_cast<unsigned>(ED25519_L[i]) - priv64[i] - borrow;
        priv64[i] = static_cast<uint8_t>(sub & 0xffu);
        borrow = (sub >> 8) & 1u;
    }
}

static void log_hex(const char *field, const uint8_t *buf, size_t len) {
    if (buf == nullptr || len == 0) return;
    char line[520];
    size_t off = 0;
    const size_t chunk = 32;
    for (size_t base = 0; base < len; base += chunk) {
        size_t n = len - base;
        if (n > chunk) n = chunk;
        char *p = line;
        size_t cap = sizeof(line);
        int w = snprintf(p, cap, "%s %s[%zu..%zu]=", P0_TAG, field, base, base + n - 1);
        if (w < 0) return;
        p += (size_t) w;
        cap -= (size_t) w;
        for (size_t i = 0; i < n && cap > 2; i++) {
            w = snprintf(p, cap, "%02x", buf[base + i]);
            if (w < 0) return;
            p += (size_t) w;
            cap -= (size_t) w;
        }
        __android_log_print(ANDROID_LOG_INFO, TAG, "%s", line);
    }
}

static void dump_p0_session(const char *phase, const uint8_t *session, const uint8_t *ecdh_shared,
                          const uint8_t *layout128) {
    __android_log_print(ANDROID_LOG_INFO, TAG, "%s phase=%s +0x120=%u +0x234=%u", P0_TAG,
                        phase, *reinterpret_cast<const uint32_t *>(session + 0x120),
                        *reinterpret_cast<const uint32_t *>(session + 0x234));
    log_hex("ecdh_shared_input", ecdh_shared, 32);
    log_hex("session_0x60", session + 0x60, 32);
    log_hex("session_0x100", session + 0x100, 32);
    log_hex("session_0xc0_128", session + 0xc0, 128);
    log_hex("layout128", layout128, 128);
}

int find_liblelink_base(struct dl_phdr_info *info, size_t /*size*/, void * /*data*/) {
    if (info->dlpi_name == nullptr || info->dlpi_name[0] == '\0') {
        return 0;
    }
    if (std::strstr(info->dlpi_name, LIBLELINK_NAME) != nullptr) {
        g_liblelink_base = info->dlpi_addr;
        return 1;
    }
    return 0;
}

struct sig_plain_job {
    lelink_signature_plain_fn fn;
    void *out64;
    void *layout;
    void *session;
};

static void *sig_plain_thread(void *arg) {
    auto *job = static_cast<sig_plain_job *>(arg);
    job->fn(job->out64, job->layout, LELINK_LAYOUT_LEN,
            static_cast<uint8_t *>(job->session) + 0x40, job->session);
    return nullptr;
}

/** 314f5c 栈较深；在独立 pthread（2MiB stack）上调用，降低主线程 SIGSEGV 风险。 */
static void invoke_signature_plain(lelink_signature_plain_fn fn, void *plain64, void *layout, void *session) {
    sig_plain_job job{fn, plain64, layout, session};
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 12u * 1024u * 1024u);
    pthread_t th;
    if (pthread_create(&th, &attr, sig_plain_thread, &job) != 0) {
        __android_log_print(ANDROID_LOG_WARN, TAG, "pthread_create failed, calling inline");
        fn(plain64, layout, LELINK_LAYOUT_LEN,
            static_cast<uint8_t *>(session) + 0x40, session);
    } else {
        pthread_join(th, nullptr);
    }
    pthread_attr_destroy(&attr);
}

bool ensure_liblelink(JNIEnv *env, jobject context) {
    if (g_liblelink_base != 0 && g_liblelink_handle != nullptr) {
        return true;
    }
    g_liblelink_handle = dlopen(LIBLELINK_NAME, RTLD_NOW | RTLD_NOLOAD);
    if (g_liblelink_handle != nullptr) {
        g_liblelink_base = 0;
        dl_iterate_phdr(find_liblelink_base, nullptr);
        if (g_liblelink_base != 0) {
            __android_log_print(ANDROID_LOG_INFO, TAG, "liblelink already mapped base=0x%lx",
                                (unsigned long) g_liblelink_base);
            return true;
        }
    }
    jclass ctxCls = env->GetObjectClass(context);
    jmethodID appInfoMid = env->GetMethodID(ctxCls, "getApplicationInfo", "()Landroid/content/pm/ApplicationInfo;");
    jobject appInfo = env->CallObjectMethod(context, appInfoMid);
    jclass appInfoCls = env->GetObjectClass(appInfo);
    jfieldID nativeDirFid = env->GetFieldID(appInfoCls, "nativeLibraryDir", "Ljava/lang/String;");
    auto nativeDir = (jstring) env->GetObjectField(appInfo, nativeDirFid);
    const char *dir = env->GetStringUTFChars(nativeDir, nullptr);
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, LIBLELINK_NAME);
    env->ReleaseStringUTFChars(nativeDir, dir);

    char srtPath[512];
    snprintf(srtPath, sizeof(srtPath), "%s/%s", dir, LIBSRT_NAME);
    void *srtHandle = dlopen(srtPath, RTLD_NOW | RTLD_GLOBAL);
    if (srtHandle == nullptr) {
        __android_log_print(ANDROID_LOG_WARN, TAG, "libsrt dlopen: %s", dlerror());
    }

    g_liblelink_handle = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
    if (g_liblelink_handle == nullptr) {
        __android_log_print(ANDROID_LOG_WARN, TAG, "dlopen failed: %s", dlerror());
        return false;
    }
    g_liblelink_base = 0;
    dl_iterate_phdr(find_liblelink_base, nullptr);
    if (g_liblelink_base == 0) {
        __android_log_print(ANDROID_LOG_WARN, TAG, "dl_iterate_phdr: base not found");
        return false;
    }
    // 勿调用官方 JNI_OnLoad：会向 com.hpplay.* 注册 native，缺类会直接 abort。
    __android_log_print(ANDROID_LOG_INFO, TAG, "liblelink base=0x%lx", (unsigned long) g_liblelink_base);
    return true;
}

/**
 * 填 30769C 前字段。
 * setup 与 verify 共用同一 Ed seed：2FF4B0 → edPriv64/+0x40=edPub；
 * setup 线上下发的是 305394(edScalar) 的 x_pk（与 edPub 同源），手机可 mont↔ed 验签。
 * +0x60 仍绑 peer setup pub（30769C memcmp）。ourPub 参数仅日志对照，不写入 +0x40。
 */
void pack_session_pre_identity(
        uint8_t *session, size_t sessionLen,
        const uint8_t *ourPriv, const uint8_t *peerPub, const uint8_t *ourSalt,
        const uint8_t *ourPub) {
    std::memset(session, 0, sessionLen);
    if (sessionLen < 0x238) return;
    if (ourPriv != nullptr) {
        auto keygen = reinterpret_cast<lelink_ed25519_keygen_fn>(
                thumb_addr(g_liblelink_base, LELINK_ED25519_KEYGEN_OFF));
        keygen(session + 0x40, session + 0x00, const_cast<uint8_t *>(ourPriv));
        int signBefore = (session[0x40 + 31] >> 7) & 1;
        xed25519_normalize(session + 0x40, session + 0x00);
        __android_log_print(
                ANDROID_LOG_INFO, TAG, "%s ed_sign_bit=%d normalized=%d", P0_TAG, signBefore,
                signBefore);
    }
    std::memcpy(session + 0x60, peerPub, 32);
    if (ourSalt != nullptr) {
        std::memcpy(session + 0x80, ourSalt, 32);
    }
    *reinterpret_cast<uint32_t *>(session + 0x120) = 0u;
    log_hex("sign_a4_edPub", session + 0x40, 32);
    if (ourPub != nullptr) {
        log_hex("setup_xPub", ourPub, 32);
    }
}

void build_layout128(
        uint8_t *layout,
        const uint8_t *peerSalt, const uint8_t *peerPub,
        const uint8_t *ourSalt, const uint8_t *ourPub) {
    std::memcpy(layout + 0, peerSalt, 32);
    std::memcpy(layout + 32, peerPub, 32);
    std::memcpy(layout + 64, ourSalt, 32);
    std::memcpy(layout + 96, ourPub, 32);
}

struct identity_job {
    lelink_handshake_identity_fn fn;
    void *session;
    void *layout;
    void *peerPub;
    int result;
};

static void *identity_thread(void *arg) {
    auto *job = static_cast<identity_job *>(arg);
    job->result = job->fn(job->session, job->layout, job->peerPub);
    return nullptr;
}

static int run_handshake_identity(void *session, void *layout128, void *peerPub) {
    auto fn = reinterpret_cast<lelink_handshake_identity_fn>(
            thumb_addr(g_liblelink_base, LELINK_HANDSHAKE_IDENTITY_OFF));
    identity_job job{fn, session, layout128, peerPub, 0};
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 4u * 1024u * 1024u);
    pthread_t th;
    if (pthread_create(&th, &attr, identity_thread, &job) != 0) {
        job.result = fn(session, layout128, peerPub);
    } else {
        pthread_join(th, nullptr);
    }
    pthread_attr_destroy(&attr);
    __android_log_print(
            job.result == 1 ? ANDROID_LOG_INFO : ANDROID_LOG_WARN, TAG, "sub_30769C -> %d",
            job.result);
    return job.result;
}

struct enc64_job {
    lelink_verify_type4_fn fn;
    void *session;
    void *out64;
    int result;
};

static void *enc64_thread(void *arg) {
    auto *job = static_cast<enc64_job *>(arg);
    job->result = job->fn(job->session, job->out64);
    return nullptr;
}

static int invoke_verify_type4(lelink_verify_type4_fn fn, void *session, void *enc64) {
    enc64_job job{fn, session, enc64, 0};
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 4u * 1024u * 1024u);
    pthread_t th;
    if (pthread_create(&th, &attr, enc64_thread, &job) != 0) {
        job.result = fn(session, enc64);
    } else {
        pthread_join(th, nullptr);
    }
    pthread_attr_destroy(&attr);
    return job.result;
}

/** 307884：把 session+0xc0 的 32B ephemeral pub 拷到 out32。 */
static int extract_session_layout(void *session, uint8_t *out32) {
    auto fn = reinterpret_cast<lelink_layout_extract_fn>(
            thumb_addr(g_liblelink_base, LELINK_LAYOUT_EXTRACT_OFF));
    int ok = fn(session, out32);
    if (ok != 1) {
        std::memcpy(out32, static_cast<uint8_t *>(session) + 0xc0, 32);
    }
    __android_log_print(
            ok == 1 ? ANDROID_LOG_INFO : ANDROID_LOG_WARN, TAG, "sub_307884 -> %d", ok);
    return ok;
}

/** @return 1 = ready for 304f5c / 3078d4.
 *  proof64 = 手机 type4：前 32B→+0xe0，作为 30769C 的 a2。 */
static int prepare_verify_session(
        uint8_t *session, size_t sessionLen, const uint8_t *ourPriv, const uint8_t *peerPub,
        const uint8_t *proof64, const uint8_t *peerSalt, const uint8_t *ourSalt,
        const uint8_t *ourPub, uint8_t *layout128) {
    pack_session_pre_identity(session, sessionLen, ourPriv, peerPub, ourSalt, ourPub);
    build_layout128(layout128, peerSalt, peerPub, ourSalt, ourPub);
    if (run_handshake_identity(session, const_cast<uint8_t *>(proof64),
                               const_cast<uint8_t *>(peerPub)) != 1) {
        return 0;
    }
    extract_session_layout(session, layout128);
    return 1;
}

}  // namespace

extern "C" JNIEXPORT jbyteArray JNICALL
Java_top_jast_miracastreceiver_lelink_LelinkNativeVerify_nativeSealVerifyType4(
        JNIEnv *env,
        jclass /*clazz*/,
        jobject context,
        jbyteArray ourPriv,
        jbyteArray shared,
        jbyteArray peerProof,
        jbyteArray peerSalt,
        jbyteArray peerPub,
        jbyteArray ourSalt,
        jbyteArray ourPub) {
    if (!ensure_liblelink(env, context)) {
        return nullptr;
    }
    if (env->GetArrayLength(peerProof) < 64) {
        return nullptr;
    }
    jbyte *pPriv = env->GetByteArrayElements(ourPriv, nullptr);
    jbyte *pShared = env->GetByteArrayElements(shared, nullptr);
    jbyte *pProof = env->GetByteArrayElements(peerProof, nullptr);
    jbyte *pPSalt = env->GetByteArrayElements(peerSalt, nullptr);
    jbyte *pPPub = env->GetByteArrayElements(peerPub, nullptr);
    jbyte *pOSalt = env->GetByteArrayElements(ourSalt, nullptr);
    jbyte *pOPub = env->GetByteArrayElements(ourPub, nullptr);

    alignas(16) uint8_t session[0x400];
    const auto *peerPubPtr = reinterpret_cast<const uint8_t *>(pPPub);
    uint8_t layout[128];
  const auto *pPrivU = reinterpret_cast<const uint8_t *>(pPriv);
    if (prepare_verify_session(
            session, sizeof(session), pPrivU, peerPubPtr,
            reinterpret_cast<const uint8_t *>(pProof),
            reinterpret_cast<const uint8_t *>(pPSalt),
            reinterpret_cast<const uint8_t *>(pOSalt),
            reinterpret_cast<const uint8_t *>(pOPub), layout) != 1) {
        env->ReleaseByteArrayElements(ourPriv, pPriv, JNI_ABORT);
        env->ReleaseByteArrayElements(shared, pShared, JNI_ABORT);
        env->ReleaseByteArrayElements(peerProof, pProof, JNI_ABORT);
        env->ReleaseByteArrayElements(peerSalt, pPSalt, JNI_ABORT);
        env->ReleaseByteArrayElements(peerPub, pPPub, JNI_ABORT);
        env->ReleaseByteArrayElements(ourSalt, pOSalt, JNI_ABORT);
        env->ReleaseByteArrayElements(ourPub, pOPub, JNI_ABORT);
        return nullptr;
    }
    std::memcpy(session + 0x100, pShared, 32);
    *reinterpret_cast<uint32_t *>(session + 0x120) = 1u;
    dump_p0_session("pre_304f5c", session, reinterpret_cast<const uint8_t *>(pShared), layout);

    alignas(16) uint8_t plain64[64];
    std::memset(plain64, 0, sizeof(plain64));

    auto fn = reinterpret_cast<lelink_signature_plain_fn>(
            thumb_addr(g_liblelink_base, LELINK_SIGNATURE_PLAIN_OFF));
    invoke_signature_plain(fn, plain64, layout, session);
    log_hex("plain64", plain64, 64);

    env->ReleaseByteArrayElements(ourPriv, pPriv, JNI_ABORT);
    env->ReleaseByteArrayElements(shared, pShared, JNI_ABORT);
    env->ReleaseByteArrayElements(peerProof, pProof, JNI_ABORT);
    env->ReleaseByteArrayElements(peerSalt, pPSalt, JNI_ABORT);
    env->ReleaseByteArrayElements(peerPub, pPPub, JNI_ABORT);
    env->ReleaseByteArrayElements(ourSalt, pOSalt, JNI_ABORT);
    env->ReleaseByteArrayElements(ourPub, pOPub, JNI_ABORT);

    jbyteArray result = env->NewByteArray(64);
    env->SetByteArrayRegion(result, 0, 64, reinterpret_cast<jbyte *>(plain64));
    __android_log_print(ANDROID_LOG_INFO, TAG, "verify sig-plain via sub_304F5C");
    return result;
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_top_jast_miracastreceiver_lelink_LelinkNativeVerify_nativeVerifyType4Enc64(
        JNIEnv *env,
        jclass /*clazz*/,
        jobject context,
        jbyteArray ourPriv,
        jbyteArray shared,
        jbyteArray peerProof,
        jbyteArray peerSalt,
        jbyteArray peerPub,
        jbyteArray ourSalt,
        jbyteArray ourPub) {
    if (!ensure_liblelink(env, context)) {
        return nullptr;
    }
    if (env->GetArrayLength(peerProof) < 64) {
        return nullptr;
    }
    jbyte *pPriv = env->GetByteArrayElements(ourPriv, nullptr);
    jbyte *pShared = env->GetByteArrayElements(shared, nullptr);
    jbyte *pProof = env->GetByteArrayElements(peerProof, nullptr);
    jbyte *pPSalt = env->GetByteArrayElements(peerSalt, nullptr);
    jbyte *pPPub = env->GetByteArrayElements(peerPub, nullptr);
    jbyte *pOSalt = env->GetByteArrayElements(ourSalt, nullptr);
    jbyte *pOPub = env->GetByteArrayElements(ourPub, nullptr);

    /* 栈副本：避免 pthread 期间 JNI 临界指针失效 */
    alignas(16) uint8_t ourPrivL[32], sharedL[32], proofL[64], peerSaltL[32], peerPubL[32],
        ourSaltL[32], ourPubL[32];
    std::memcpy(ourPrivL, pPriv, 32);
    std::memcpy(sharedL, pShared, 32);
    std::memcpy(proofL, pProof, 64);
    std::memcpy(peerSaltL, pPSalt, 32);
    std::memcpy(peerPubL, pPPub, 32);
    std::memcpy(ourSaltL, pOSalt, 32);
    std::memcpy(ourPubL, pOPub, 32);
    env->ReleaseByteArrayElements(ourPriv, pPriv, JNI_ABORT);
    env->ReleaseByteArrayElements(shared, pShared, JNI_ABORT);
    env->ReleaseByteArrayElements(peerProof, pProof, JNI_ABORT);
    env->ReleaseByteArrayElements(peerSalt, pPSalt, JNI_ABORT);
    env->ReleaseByteArrayElements(peerPub, pPPub, JNI_ABORT);
    env->ReleaseByteArrayElements(ourSalt, pOSalt, JNI_ABORT);
    env->ReleaseByteArrayElements(ourPub, pOPub, JNI_ABORT);

    alignas(16) uint8_t session[0x400];
    uint8_t layout[128];
    if (prepare_verify_session(
                session, sizeof(session), ourPrivL, peerPubL, proofL, peerSaltL, ourSaltL, ourPubL,
                layout) != 1) {
        return nullptr;
    }
    /* 30769C 写入 +0xc0/+0x100；发端 identity/签 CTR 用 setup ECDH（见 golden 笔记）。
     * 覆盖 +0x100 为 shared，与手机用 setup shared 解密 M2 对齐。 */
    std::memcpy(session + 0x100, sharedL, 32);
    *reinterpret_cast<uint32_t *>(session + 0x120) = 1u;
    *reinterpret_cast<uint32_t *>(session + 0x234) = 7u;
    dump_p0_session("pre_3078d4", session, sharedL, layout);

    /* shake_m2 type4 = 307884(session+0xc0 的 32B) ‖ 3078D4(enc64)。 */
    alignas(16) uint8_t prefix32[32];
    std::memset(prefix32, 0, sizeof(prefix32));
    if (extract_session_layout(session, prefix32) != 1) {
        std::memcpy(prefix32, session + 0xc0, 32);
    }

    alignas(16) uint8_t enc64[64];
    std::memset(enc64, 0, sizeof(enc64));

    auto fn = reinterpret_cast<lelink_verify_type4_fn>(
            thumb_addr(g_liblelink_base, LELINK_VERIFY_TYPE4_OFF));
    int ok = invoke_verify_type4(fn, session, enc64);

    if (ok != 1) {
        __android_log_print(ANDROID_LOG_WARN, TAG, "%s sub_3078D4 returned %d", P0_TAG, ok);
        return nullptr;
    }
    log_hex("enc64", enc64, 64);
    dump_p0_session("post_3078d4", session, sharedL, layout);
    __android_log_print(ANDROID_LOG_INFO, TAG, "%s OK native-3078d4", P0_TAG);

    /* 门闩：实机证明 msg=session+0xc0 前 64B；pk 应对齐 setup ourPub。 */
    {
        alignas(16) uint8_t sigKey[16], sigIv[16], sigPlain[64], msg[128];
        auto kdf = reinterpret_cast<lelink_kdf_fn>(thumb_addr(g_liblelink_base, LELINK_KDF_OFF));
        const char *lk = "LELINK-VERIFY_SIGNATURE-KEY";
        const char *ln = "LELINK-VERIFY-SIGNATURE-NONCE";
        int kOk = kdf(session + 0x100, 32, const_cast<char *>(lk), 27, sigKey, 16);
        int nOk = kdf(session + 0x100, 32, const_cast<char *>(ln), 29, sigIv, 16);
        alignas(16) uint8_t aesCtx[280];
        auto aesNew = reinterpret_cast<lelink_aes_new_fn>(
                thumb_addr(g_liblelink_base, LELINK_AES_NEW_OFF));
        auto aesSet = reinterpret_cast<lelink_aes_setkey_fn>(
                thumb_addr(g_liblelink_base, LELINK_AES_SETKEY_OFF));
        auto aesCrypt = reinterpret_cast<lelink_aes_crypt_fn>(
                thumb_addr(g_liblelink_base, LELINK_AES_CRYPT_OFF));
        auto aesFree = reinterpret_cast<lelink_aes_free_fn>(
                thumb_addr(g_liblelink_base, LELINK_AES_FREE_OFF));
        std::memset(aesCtx, 0, sizeof(aesCtx));
        // 2F8188 就地初始化 ctx（R0=buf），与 307BA0 一致
        reinterpret_cast<void (*)(void *)>(thumb_addr(g_liblelink_base, LELINK_AES_NEW_OFF))(aesCtx);
        (void) aesNew;
        aesSet(aesCtx, sigKey, 128);
        alignas(16) uint8_t iv[16];
        std::memcpy(iv, sigIv, 16);
        std::memcpy(sigPlain, enc64, 64);
        aesCrypt(aesCtx, 0, 64, iv, enc64, sigPlain);
        aesFree(aesCtx);
        std::memcpy(msg, session + 0xc0, 128);
        auto ver = reinterpret_cast<lelink_ed25519_verify_fn>(
                thumb_addr(g_liblelink_base, LELINK_ED25519_VERIFY_OFF));
        int self64 = (kOk && nOk) ? ver(sigPlain, msg, 64, session + 0x40) : 0;
        int self128 = (kOk && nOk) ? ver(sigPlain, msg, 128, session + 0x40) : 0;
        int selfSetup64 = (kOk && nOk) ? ver(sigPlain, msg, 64, ourPubL) : 0;
        __android_log_print(
                ANDROID_LOG_INFO, TAG,
                "%s self64=%d self128=%d selfSetup64=%d kdf=%d/%d plainHead=%02x%02x",
                P0_TAG, self64, self128, selfSetup64, kOk, nOk, sigPlain[0], sigPlain[1]);
        log_hex("self_sig", sigPlain, 64);
    }

    jbyteArray result = env->NewByteArray(96);
    env->SetByteArrayRegion(result, 0, 32, reinterpret_cast<jbyte *>(prefix32));
    env->SetByteArrayRegion(result, 32, 64, reinterpret_cast<jbyte *>(enc64));
    __android_log_print(ANDROID_LOG_INFO, TAG, "verify type4 m2=96B via 307884||3078D4");
    return result;
}

/** 官方 305394：point==null 时对 base 做 keygen；否则 ECDH。 */
extern "C" JNIEXPORT jbyteArray JNICALL
Java_top_jast_miracastreceiver_lelink_LelinkNativeVerify_nativeCurveScalarmult(
        JNIEnv *env, jclass /*clazz*/, jobject context, jbyteArray scalar, jbyteArray pointOrNull) {
    if (!ensure_liblelink(env, context)) return nullptr;
    if (env->GetArrayLength(scalar) < 32) return nullptr;
    jbyte *pScalar = env->GetByteArrayElements(scalar, nullptr);
    alignas(16) uint8_t out[32], sc[32], pt[32];
    std::memcpy(sc, pScalar, 32);
    env->ReleaseByteArrayElements(scalar, pScalar, JNI_ABORT);
    void *pointArg = nullptr;
    if (pointOrNull != nullptr && env->GetArrayLength(pointOrNull) >= 32) {
        jbyte *pPt = env->GetByteArrayElements(pointOrNull, nullptr);
        std::memcpy(pt, pPt, 32);
        env->ReleaseByteArrayElements(pointOrNull, pPt, JNI_ABORT);
        pointArg = pt;
    }
    auto curve = reinterpret_cast<lelink_curve_fn>(thumb_addr(g_liblelink_base, LELINK_CURVE_OFF));
    curve(out, sc, pointArg);
    jbyteArray result = env->NewByteArray(32);
    env->SetByteArrayRegion(result, 0, 32, reinterpret_cast<jbyte *>(out));
    return result;
}

/**
 * 2FF4B0(seed) → edPub32‖edPriv64（96B）。
 * edPriv64[0:32] 即已钳位标量，可直接喂 305394 得到与签名同源的 x_pk。
 */
extern "C" JNIEXPORT jbyteArray JNICALL
Java_top_jast_miracastreceiver_lelink_LelinkNativeVerify_nativeEd25519Keygen(
        JNIEnv *env, jclass /*clazz*/, jobject context, jbyteArray seed32) {
    if (!ensure_liblelink(env, context)) return nullptr;
    if (env->GetArrayLength(seed32) < 32) return nullptr;
    jbyte *pSeed = env->GetByteArrayElements(seed32, nullptr);
    alignas(16) uint8_t seed[32], edPub[32], edPriv[64];
    std::memcpy(seed, pSeed, 32);
    env->ReleaseByteArrayElements(seed32, pSeed, JNI_ABORT);
    auto keygen = reinterpret_cast<lelink_ed25519_keygen_fn>(
            thumb_addr(g_liblelink_base, LELINK_ED25519_KEYGEN_OFF));
    keygen(edPub, edPriv, seed);
    int signBefore = (edPub[31] >> 7) & 1;
    xed25519_normalize(edPub, edPriv);
    __android_log_print(
            ANDROID_LOG_INFO, TAG, "%s keygen ed_sign_bit=%d normalized=%d", P0_TAG, signBefore,
            signBefore);
    jbyteArray result = env->NewByteArray(96);
    env->SetByteArrayRegion(result, 0, 32, reinterpret_cast<jbyte *>(edPub));
    env->SetByteArrayRegion(result, 32, 64, reinterpret_cast<jbyte *>(edPriv));
    return result;
}