#pragma once
// 方案书 4.2：寄存器上下文与间接调用分发表
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/mman.h>
#include "guest_heap.h"
#include <unistd.h>
#include <time.h>  // nanosleep：打表冲突时让后到的一路等赢家写完（见 mew_unimpl_dump）
#include <unordered_map>
#include <algorithm>
#include <vector>
#include <map>
#include <mutex>
#include <atomic>

struct X64Ctx;  // 前向声明：环形追踪与 SSE 辅助早于完整定义

// 前置声明：dispatch_indirect 的 null-target 日志要用它（定义在 mem_read 之前，见下）
inline uint64_t mew_guest_ret(X64Ctx* ctx);

// 运行时兜底桥（定义在 shims/win32_kernel32.cpp）：按 API 名直接执行垫片。
// dispatch_indirect 遇到「未绑定的 IAT 槽」时把槽里的 RVA 解成 API 名，再经这里调用实现。
extern "C" int mew_call_api_by_name(const char* name, X64Ctx* ctx);

struct alignas(16) XmmReg {
    union {
        uint8_t  u8[16];
        uint16_t u16[8];
        uint32_t u32[4];
        uint64_t u64[2];
        float    f32[4];
        double   f64[2];
    };
};

struct TraceEntry {
    uint64_t va;
    const char* tag;   // 普通函数为 nullptr，垫片传 API 名
    uint64_t rcx;
    uint64_t ret;      // 调用点（函数入口时的返回地址），用于定位是谁调的这一层
};

struct CallRingTrace {
    static constexpr size_t N = 64;
    TraceEntry buf[N]{};
    size_t idx = 0;

    void push(uint64_t va, const char* tag, uint64_t rcx, uint64_t ret = 0) {
        buf[idx & (N - 1)] = TraceEntry{va, tag, rcx, ret};
        idx++;
    }

    // 只打印最后 n 帧（周期采样用）
    void dump_tail(size_t n) const {
        size_t start = idx > n ? idx - n : 0;
        for (size_t i = start; i < idx; ++i) {
            const auto& e = buf[i & (N - 1)];
            if (e.tag) std::fprintf(stderr, "    [%zu] API  %s\n", i, e.tag);
            else std::fprintf(stderr, "    [%zu] FUNC sub_0x%llx (rcx=0x%llx)\n", i,
                              (unsigned long long)e.va, (unsigned long long)e.rcx);
        }
    }

    void dump(const char* reason) const {
        std::fprintf(stderr, "\n===== CALL RING TRACE (%s) =====\n", reason);
        size_t start = idx > N ? idx - N : 0;
        for (size_t i = start; i < idx; ++i) {
            const auto& e = buf[i & (N - 1)];
            if (e.tag)
                std::fprintf(stderr, "  [%zu] API  %s (rcx=0x%llx ret=0x%llx)\n", i, e.tag,
                             (unsigned long long)e.rcx, (unsigned long long)e.ret);
            else
                std::fprintf(stderr, "  [%zu] FUNC sub_0x%llx (rcx=0x%llx ret=0x%llx)\n", i,
                             (unsigned long long)e.va, (unsigned long long)e.rcx,
                             (unsigned long long)e.ret);
        }
        std::fprintf(stderr, "====================================\n");
    }
};

inline CallRingTrace& call_trace() {
    static thread_local CallRingTrace t;
    return t;
}

inline X64Ctx*& cur_ctx_ptr() {
    // thread_local：真线程（MEW_REAL_THREADS=1）下每个 worker 有独立的 X64Ctx，
    // 这个指针必须是每线程一份，否则日志/采样/cur_fn 会串到别的线程去。
    static thread_local X64Ctx* p = nullptr;
    return p;
}

inline uint64_t& cur_fn_va() {
    static thread_local uint64_t v = 0;   // 同上：每线程一份
    return v;
}

// 入口观测：MEW_TRACE_FN=0x<va> 时，每次进入该函数打印一次寄存器快照（前 40 次）。
inline const std::vector<uint64_t>& mew_trace_fns() {
    static const std::vector<uint64_t> v = [] {
        std::vector<uint64_t> out;
        const char* e = std::getenv("MEW_TRACE_FN");
        if (!e) return out;
        const char* p = e;
        while (*p) {
            char* end = nullptr;
            unsigned long long x = std::strtoull(p, &end, 0);
            if (end == p) break;
            out.push_back((uint64_t)x);
            p = end;
            while (*p == ',' || *p == ' ') ++p;
        }
        return out;
    }();
    return v;
}

// 支持 `MEW_TRACE_FN=0xaaa,0xbbb`：多个函数一起观测（入口 + 返回点都会打印）。
inline bool mew_trace_match(uint64_t va) {
    for (uint64_t x : mew_trace_fns()) if (x == va) return true;
    return false;
}

// MEW_TRACE_N：每个被观测函数最多打多少条 [fn] 快照（默认 40）。
// 设成 0 表示不封顶（真线程长跑慎用）。
inline int mew_trace_cap() {
    static int v = [] {
        const char* e = std::getenv("MEW_TRACE_N");
        return e ? (int)std::strtol(e, nullptr, 0) : 40;
    }();
    return v;
}

inline uint64_t mew_trace_fn() {
    const auto& v = mew_trace_fns();
    return v.empty() ? 0ULL : v.front();
}

// MEW_TRACE_MEM=0x<va>[,0x<va>...]：配合 MEW_TRACE_FN，进入被观测函数时
// 依次打印这些固定地址的 qword 内容。用来一次性看清「哨兵全局 / cookie / 链表头」
// 到底是什么值（例子：0x1413bb4e8,0x1413bb500,0x1412f2880）。
inline const std::vector<uint64_t>& mew_trace_mem() {
    static const std::vector<uint64_t> v = [] {
        std::vector<uint64_t> out;
        const char* e = std::getenv("MEW_TRACE_MEM");
        if (!e) return out;
        const char* p = e;
        while (*p) {
            char* end = nullptr;
            unsigned long long x = std::strtoull(p, &end, 0);
            if (end == p) break;
            out.push_back((uint64_t)x);
            p = end;
            while (*p == ',' || *p == ' ') ++p;
        }
        return out;
    }();
    return v;
}

// 活锁刹车：run 45951868177 出现过「同一个 compare 被调用 2.67 亿次」的活锁，
// 表现为 SAFE 趟 timeout（不是慢，是死循环），整轮只拿到一条 SAMPLE，诊断价值极低。
// 这里在函数入口统计「连续相同 (VA, rcx, rdx)」的次数，超过阈值就 dump 调用环并 abort，
// 把超时变成一次带现场的崩溃。MEW_LIVELOCK_N 可调，0 表示关闭。
inline uint64_t& mew_livelock_n() {
    static uint64_t v = [] {
        const char* e = std::getenv("MEW_LIVELOCK_N");
        if (e) return (uint64_t)std::strtoull(e, nullptr, 0);
        return (uint64_t)20000000ULL;   // 默认 2000 万次，正常循环远远到不了
    }();
    return v;
}
inline void mew_livelock_note(uint64_t va, uint64_t rcx, uint64_t rdx) {
    const uint64_t limit = mew_livelock_n();
    if (!limit) return;
    // 指纹：把 (VA, rcx, rdx) 混成一个数，便于比较"两步前"的状态。
    uint64_t fp = va * 0x9E3779B97F4A7C15ULL;
    fp ^= (rcx + 0x165667B19E3779F9ULL) * 0xC2B2AE3D27D4EB4FULL;
    fp ^= (rdx + 0x27D4EB2F165667C5ULL) * 0x9E3779B185EBCA87ULL;
    // run 45953571612 的活锁是**二周期** A,B,A,B…（memcmp / string::compare 交替），
    // 每一步的 (VA,rcx,rdx) 都在变，所以"连续相同"永远凑不满。
    // 这里同时检测"与两步前相同"的跑长度，二周期才会被抓住。
    static uint64_t prev1 = 0, prev2 = 0, run_same = 0, run_cycle = 0;
    if (fp == prev2) {
        if (++run_cycle >= limit) {
            std::fprintf(stderr,
                "[LIVELOCK] 二周期 fp=0x%llx va=0x%llx rcx=0x%llx 连续 %llu 次（阈值 %llu）\n",
                (unsigned long long)fp, (unsigned long long)va,
                (unsigned long long)rcx, (unsigned long long)run_cycle,
                (unsigned long long)limit);
            call_trace().dump("livelock");
            std::abort();
        }
    } else {
        run_cycle = 0;
    }
    prev2 = prev1;
    prev1 = fp;
    static uint64_t last_va = 0, last_rcx = 0, last_rdx = 0, run = 0;
    if (va == last_va && rcx == last_rcx && rdx == last_rdx) {
        if (++run >= limit) {
            std::fprintf(stderr,
                "[LIVELOCK] va=0x%llx rcx=0x%llx rdx=0x%llx 连续 %llu 次（阈值 %llu）\n",
                (unsigned long long)va, (unsigned long long)rcx,
                (unsigned long long)rdx, (unsigned long long)run,
                (unsigned long long)limit);
            call_trace().dump("livelock");
            std::abort();
        }
    } else {
        last_va = va; last_rcx = rcx; last_rdx = rdx; run = 1;
    }
}

// 是否已经进过 exe 的 main（0x1409b5230）。
// 依据：`ret` 被 lift 成 `ctx->rsp += 8; return;`，也就是**每个 guest 函数都直接返回
// 到宿主**。所以我们从 _initterm 内部 resume 回去以后，_initterm 跑完最后一条 `ret`
// 是 return 回宿主，而不是"回到 __scrt_common_main_seh 继续调 main"——main 天然不会跑。
// 必须在链尾显式补一次 main，但要先确认它没被跑过，否则会重复初始化。
inline bool& mew_saw_main() {
    static bool v = false;
    return v;
}
inline void mew_note_entry(uint64_t va) {
    if (va == 0x1409b5230ULL) mew_saw_main() = true;
}

// ===== v107：位流读 ring（纯观测；不归零、不扩守卫、不动 MEW_BITCAP 默认值）=====
// 目标：抓到 length_error("invalid hash bucket count") 之前那 64 次位流读。
// v104 的 throw 链：0x140b6e1d0 → 0x140a58b30 → 建 std::string → 0x1400a30e0(map,size)
//   → 桶数超 2^59 → RaiseException。也就是说「位流族读出一个垃圾长度」是源头。
// 逐条打印几十万行既拖速度又看不出重点，所以只留**最后 64 条**，只在触发时整段倒出。
// 字段偏移按 VA 分支（与 mew_bitstream_fields 一致）：
//   0x140a58b30      pos@+0x10 buf@+0x18   ← v103 那 20 条 [bitcap] 里一条都没有它
//   其余三个 family   pos@+0x08 buf@+0x10
// guest_mapped 的定义在文件后段（1518 行），这里先声明 —— 门禁实测要它：
// runtime/include/x64_runtime.h:304: error: 'guest_mapped' was not declared in this scope
inline bool guest_mapped(uint64_t addr, size_t n);

struct MewBsRingRec {
    uint64_t cfn = 0, s = 0, buf = 0, addr = 0, n = 0, casz = 0;
    uint64_t val = 0;   // 该地址读出的原始字节（最多 8 字节，小端）
    int64_t  pos = -1;
    int64_t  over = -1;   // addr + n - (buf + casz)；casz 未知时 -1（不参与判读）
};
inline MewBsRingRec (&mew_bs_ring())[64] {
    static thread_local MewBsRingRec r[64];
    return r;
}
inline unsigned long long& mew_bs_ring_head() {
    static thread_local unsigned long long h = 0;
    return h;
}
inline bool mew_bs_ring_on() {
    static int cached = -1;
    if (cached < 0) {
        const char* v = std::getenv("MEW_BSRING");
        cached = (v && v[0] == '0') ? 0 : 1;   // 默认开；MEW_BSRING=0 关
    }
    return cached == 1;
}
inline void mew_bs_ring_push(uint64_t cfn, uint64_t s, uint64_t buf, uint64_t addr,
                             uint64_t n, int64_t pos, uint64_t casz, int64_t over,
                             uint64_t val) {
    MewBsRingRec& x = mew_bs_ring()[mew_bs_ring_head() % 64ull];
    x.cfn = cfn; x.s = s; x.buf = buf; x.addr = addr; x.n = n;
    x.pos = pos; x.casz = casz; x.over = over; x.val = val;
    ++mew_bs_ring_head();
}
inline void mew_bs_ring_dump(const char* why, uint64_t va, uint64_t rcx, uint64_t rdx) {
    if (!mew_bs_ring_on()) return;
    static int nshot = 0;
    if (nshot++ >= 6) return;
    const MewBsRingRec (&r)[64] = mew_bs_ring();
    const unsigned long long h = mew_bs_ring_head();
    const unsigned long long cnt = h < 64ull ? h : 64ull;
    std::fprintf(stderr,
                 "\n===== BSRING DUMP (%s) va=0x%llx rcx=0x%llx rdx=0x%llx "
                 "head=%llu cnt=%llu =====\n",
                 why, (unsigned long long)va, (unsigned long long)rcx,
                 (unsigned long long)rdx, h, cnt);
    for (unsigned long long i = 0; i < cnt; ++i) {
        const MewBsRingRec& x = r[(h - cnt + i) % 64ull];
        std::fprintf(stderr,
                     "  [bsring] #%llu cfn=0x%llx s=0x%llx buf=0x%llx pos=%lld "
                     "addr=0x%llx n=%llu casz=%llu over=%lld val=0x%llx\n",
                     i, (unsigned long long)x.cfn, (unsigned long long)x.s,
                     (unsigned long long)x.buf, (long long)x.pos,
                     (unsigned long long)x.addr, (unsigned long long)x.n,
                     (unsigned long long)x.casz, (long long)x.over,
                     (unsigned long long)x.val);
    }
    std::fprintf(stderr, "===== BSRING END =====\n");
}
// 触发点：0x1400a30e0 = _Hash 算新桶数的入口。逐字节解出来的语义是
//     mov r8,[rcx+0x38] ; cvtsi2ss xmm1,rdx ; divss xmm1,[rcx] ; cvttss2si ecx,xmm1
// 即 count = (int)(size / *(float*)rcx)，[rcx] 是 max_load_factor、rdx 是待插入 size。
// 所以「垃圾」可能来自两处，必须两个都盯：
//   (a) size 巨大 —— 真实的 std::string 长度不可能到 2^31（资产包一共才 5 GB）；
//   (b) max_load_factor 是 0/NaN/异常值 —— 除法得 inf，cvttss2si 给 0x80000000，
//       再被扩展成 0xffffffff80000000，这正是 [bucket] 在 v50/v54 抓到的那个值。
// 只按 (a) 设 2^40 会漏掉 (b)：那种情况下 rdx 是完全正常的字符串长度。
inline void mew_bs_ring_note(uint64_t va, uint64_t rcx, uint64_t rdx, uint64_t r8,
                             uint64_t r9) {
    if (!mew_bs_ring_on()) return;
    // 第二个触发点：0x140051350 = std::string 构造。v104 的 CALL RING 里 0x140a58b30
    // 返回后结果直接进它，所以「ring 里全是合法读、over<=0，但长度是 2^59 量级」这种
    // 解码器内部出错的情况，只能在这里抓 —— 只看 over 会得出「读层没问题」的半截结论。
    if (va == 0x140051350ull) {
        if (rdx < (1ull << 31) && r8 < (1ull << 31) && r9 < (1ull << 31)) return;
        static int nshot2 = 0;
        if (nshot2++ >= 4) return;
        std::fprintf(stderr,
                     "[bsring] trigger str-ctor va=0x%llx rcx=0x%llx rdx=0x%llx "
                     "r8=0x%llx r9=0x%llx\n",
                     (unsigned long long)va, (unsigned long long)rcx,
                     (unsigned long long)rdx, (unsigned long long)r8,
                     (unsigned long long)r9);
        mew_bs_ring_dump("str-ctor-big-len", va, rcx, rdx);
        return;
    }
    if (va != 0x1400a30e0ull) return;
    float mlf = 0.0f;
    bool mok = false;
    if (rcx && guest_mapped(rcx, 8)) {
        std::memcpy(&mlf, reinterpret_cast<const void*>((uintptr_t)rcx), sizeof(mlf));
        mok = true;
    }
    const bool big_size = (rdx >= (1ull << 31));           // 无符号比较：负值也命中；取 >= 因为 cvttss2si 在恰好 2^31 时已给 indefinite
    const bool bad_mlf = !mok || !(mlf > 0.0f) || !(mlf <= 8.0f);   // 0/NaN/inf/离谱
    if (!big_size && !bad_mlf) return;
    static int nshot = 0;
    if (nshot++ >= 6) return;
    std::fprintf(stderr,
                 "[bsring] trigger va=0x%llx rdx=0x%llx big_size=%d mlf=%.9g mapped=%d\n",
                 (unsigned long long)va, (unsigned long long)rdx, big_size ? 1 : 0,
                 (double)mlf, mok ? 1 : 0);
    mew_bs_ring_dump(big_size ? "big-size" : "bad-load-factor", va, rcx, rdx);
}

// ===== v43：桶数越界探针（v38/v42 同一份，接在位流守卫族之上） =====
// 0x140062450 是「_Hash 新桶数」检查被内联进来的一份，等价于
//     if (rdx 超过 2^59) throw length_error("invalid hash bucket count")
// v33（1800 秒窗口）里 SEH depth=3 的冷桩正是 0x1400626e2，所以抛的是这一份；
// v38 默认拿 0x1403862d0 那条同源副本，那次没响就是因为抛的不是它。
// 触发时把 rcx 起 0x40 字节原样 dump：可以分辨「_Max_load_factor == 0.0，除法得
// inf/NaN，cvttsd2si 给 2^63」还是「容器字段本身是垃圾」。
inline uint64_t mew_bucket_limit() {
    static uint64_t v = [] {
        const char* e = std::getenv("MEW_BUCKET_LIMIT");
        if (e && e[0]) return (uint64_t)std::strtoull(e, nullptr, 0);
        return (uint64_t)1ULL << 59;
    }();
    return v;
}
inline bool mew_bucket_guard_on() {
    static bool v = [] {
        const char* e = std::getenv("MEW_BUCKET_GUARD");
        return !(e && e[0] == '0');
    }();
    return v;
}
inline uint64_t mew_bucket_probe_va() {
    static uint64_t v = [] {
        const char* e = std::getenv("MEW_BUCKET_VA");
        if (e && e[0]) return (uint64_t)std::strtoull(e, nullptr, 0);
        return (uint64_t)0x140062450ULL;   // v42：SEH depth=3 的冷桩 0x1400626e2 属于本函数，不是 0x1403862d0
    }();
    return v;
}
// 没显式给 MEW_BUCKET_VA 时，两个「同一条被内联的 _Hash 桶数检查」都认：
//   0x140062450  SEH depth=3 冷桩 0x1400626e2 在这里 —— v33 实际抛的就是它
//   0x1403862d0  另一份同源内联副本（v38 的默认值，那次没响就是因为抛的不是它）
inline bool mew_bucket_probe_hit(uint64_t va) {
    static const bool explicit_va = [] {
        const char* e = std::getenv("MEW_BUCKET_VA");
        return (e && e[0]) ? true : false;
    }();
    if (explicit_va) return va == mew_bucket_probe_va();
    static const uint64_t kV[] = {
        0x14004b620ULL, 0x140062450ULL, 0x1400da430ULL, 0x1400da620ULL,
        0x140124050ULL, 0x140185670ULL, 0x140185830ULL, 0x140185a20ULL,
        0x1401aa930ULL, 0x1401d7ba0ULL, 0x1403862d0ULL, 0x1408ce010ULL,
        0x140948560ULL, 0x1409a4d30ULL, 0x140a2bd90ULL, 0x140a2e310ULL,
        // v107e：真正的「算新桶数」入口。v104 的 [bucket] 只在 0x140062450（检查副本）
        // 响过，这个入口一条都没有 —— 白名单一直漏了它。
        0x1400a30e0ULL};
    for (size_t k = 0; k < sizeof(kV) / sizeof(kV[0]); ++k)
        if (va == kV[k]) return true;
    return false;
}
inline bool guest_mapped(uint64_t addr, size_t n);   // 定义在文件后段，这里先声明

// 只在「进入被观测函数且 rdx 超阈值」时打，其余路径就是一次比较 + 一次比较。
inline void mew_bucket_guard(uint64_t va, uint64_t rcx, uint64_t rdx) {
    if (!mew_bucket_guard_on()) return;
    if (rdx <= mew_bucket_limit()) return;
    if (!mew_bucket_probe_hit(va)) return;
    static std::atomic<int> nshot{0};
    if (nshot.fetch_add(1, std::memory_order_relaxed) >= 8) return;
    uint64_t q[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    const bool okm = guest_mapped(rcx, sizeof(q));
    if (okm) std::memcpy(q, reinterpret_cast<const void*>((uintptr_t)rcx), sizeof(q));
    float f0 = 0.0f;
    std::memcpy(&f0, &q[0], sizeof(f0));
    const int sentinel = (rdx == 0x8000000000000000ULL) ? 1 : 0;
    std::fprintf(stderr,
        "[bucket] 0x%llx 入口 rdx=0x%llx sentinel=%d rcx=0x%llx mapped=%d f0=%.9g\n",
        (unsigned long long)va, (unsigned long long)rdx, sentinel,
        (unsigned long long)rcx, okm ? 1 : 0, (double)f0);
    if (okm) {
        for (int _i = 0; _i < 8; ++_i)
            std::fprintf(stderr, "[bucket]   rcx+0x%02x = 0x%016llx\n",
                         _i * 8, (unsigned long long)q[_i]);
    }
    call_trace().dump("bucket-rehash");
}

// v61 前置声明（定义在位流探针区之后）：shape 记录循环与解码器的逐次计数。
inline void mew_shape_note(uint64_t va, X64Ctx* ctx);
// v68：正常发布方 0x140a3a600 的入口计数（纯诊断）。
inline void mew_pub_note(uint64_t va, X64Ctx* ctx);
// v121：字形表入口 0x140a58b30 与桶数请求 0x1400a30e0 的观测（纯诊断，不改行为）。
inline void mew_glyph_note(uint64_t va, X64Ctx* ctx);
inline void mew_minb_note(uint64_t va, X64Ctx* ctx);
inline void mew_sink_note(uint64_t va, X64Ctx* ctx);

#define MEW_SET_CUR_FN(CTX, VA)                                                   \
    do {                                                                          \
        cur_ctx_ptr() = (CTX);                                                    \
        cur_fn_va() = (uint64_t)(VA);                                             \
        mew_note_entry((uint64_t)(VA));                                           \
        if (mew_bitcap_family((uint64_t)(VA))) {                                  \
            MewBitStreamSlots& _bs = mew_bitstream_slots();                       \
            _bs.rdi_ = (CTX)->rdi; _bs.rsi_ = (CTX)->rsi;                          \
            _bs.rbx_ = (CTX)->rbx; _bs.rcx_ = (CTX)->rcx;                         \
        }                                                                         \
        mew_livelock_note((uint64_t)(VA), (CTX)->rcx, (CTX)->rdx);                \
        mew_bucket_guard((uint64_t)(VA), (CTX)->rcx, (CTX)->rdx);                 \
        mew_glyph_note((uint64_t)(VA), (CTX));                                    \
        mew_minb_note((uint64_t)(VA), (CTX));                                     \
        mew_sink_note((uint64_t)(VA), (CTX));                                     \
        mew_bs_ring_note((uint64_t)(VA), (CTX)->rcx, (CTX)->rdx,                 \
                           (CTX)->r8, (CTX)->r9);                                  \
        if ((uint64_t)(VA) == 0x140b70650ull || (uint64_t)(VA) == 0x140b6f980ull) \
            mew_shape_note((uint64_t)(VA), (CTX));                                \
        if ((uint64_t)(VA) == 0x140a3a600ull)                                       \
            mew_pub_note((uint64_t)(VA), (CTX));                                      \
        mew_sitch_note((uint64_t)(VA), (CTX));                                    \
        mew_ins_note((uint64_t)(VA), (CTX));                                      \
        mew_zero_rec_note((uint64_t)(VA), (CTX));                                 \
        mew_tlsvec_note((uint64_t)(VA), (CTX));                                    \
        mew_parse_note((uint64_t)(VA), (CTX));                                    \
        call_trace().push((uint64_t)(VA), nullptr, (CTX)->rcx, mew_guest_ret(CTX)); \
        {                                                                         \
            FnEntryFrame& _f = fn_entry_frame();                                  \
            _f.rsp = (CTX)->rsp; _f.rbx = (CTX)->rbx; _f.rbp = (CTX)->rbp;        \
            _f.rsi = (CTX)->rsi; _f.rdi = (CTX)->rdi; _f.r12 = (CTX)->r12;        \
            _f.r13 = (CTX)->r13; _f.r14 = (CTX)->r14; _f.r15 = (CTX)->r15;        \
            _f.valid = true;                                                      \
        }                                                                         \
        if (mew_trace_match((uint64_t)(VA))) {                                   \
            static int _mew_tn = 0;                                               \
            const int _cap = mew_trace_cap();                              \
            if (_cap <= 0 || _mew_tn++ < _cap) {                                                 \
                std::fprintf(stderr,                                               \
                    "[fn] 0x%llx rcx=0x%llx rdx=0x%llx r8=0x%llx r9=0x%llx rsp=0x%llx rax=0x%llx\n", \
                    (unsigned long long)(VA), (unsigned long long)(CTX)->rcx,      \
                    (unsigned long long)(CTX)->rdx, (unsigned long long)(CTX)->r8, \
                    (unsigned long long)(CTX)->r9, (unsigned long long)(CTX)->rsp, \
                    (unsigned long long)(CTX)->rax);                              \
                /* callee-saved 也要打：0x140385f80 里紧跟容量检查的是            \
                   `cmp [_Mysize], r12` + `je <too long>`，r12 的取值直接分流     \
                   「第 9 次被一个假的 max_size 卡住」和「该 rehash 却没 rehash」。*/ \
                std::fprintf(stderr,                                               \
                    "[fn]   rbx=0x%llx rsi=0x%llx rdi=0x%llx rbp=0x%llx "          \
                    "r12=0x%llx r13=0x%llx r14=0x%llx r15=0x%llx\n",              \
                    (unsigned long long)(CTX)->rbx, (unsigned long long)(CTX)->rsi, \
                    (unsigned long long)(CTX)->rdi, (unsigned long long)(CTX)->rbp, \
                    (unsigned long long)(CTX)->r12, (unsigned long long)(CTX)->r13, \
                    (unsigned long long)(CTX)->r14, (unsigned long long)(CTX)->r15); \
                mew_probe_qword("[fn:rcx+0x88]", (CTX)->rcx + 0x88);              \
                mew_probe_qword("[fn:rdx]", (CTX)->rdx);                          \
                for (uint64_t _a : mew_trace_mem()) {                              \
                    mew_probe_qword("[mem]", _a);                                   \
                    mew_probe_triple("[triple]", _a);                               \
                }                                                                   \
                mew_probe_chain("[fn:[[rcx]]]", (CTX)->rcx);                      \
            }                                                                     \
        }                                                                         \
    } while (0)
// 最近一次进入的垫片（Win32 API）名字。垫片不经过 MEW_SET_CUR_FN，所以
// cur_fn_va() 会停在调用者的函数上，`[SAFE]` 日志就指错人；有了这个名字，
// 能直接看出「是不是垫片里写崩的、是哪个垫片」。
// 最近一条「做内存写」的 guest 指令地址。由 lifter 在每次 storeExpr 前写一次，
// SAFE 日志带上它，就能把「在哪个函数里」精确到「哪一条指令」。
inline uint64_t& last_mem_pc() {
    static uint64_t v = 0;
    return v;
}
inline const char*& cur_api_name() {
    static const char* v = "";
    return v;
}
#define MEW_TRACE_API(CTX, NAME) \
    do {                                                                       \
        cur_api_name() = (NAME);                                               \
        call_trace().push(0, (NAME), (CTX)->rcx, mew_guest_ret(CTX));          \
    } while (0)

struct X64Ctx {
    uint64_t rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi;
    uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
    XmmReg   xmm[16];
    // AVX：x86-64 只有 16 个 XMM 寄存器，VEX 编码把它们扩成 256 位（YMM）。
    // 项目原本只建模低 128 位；这里单独存每个寄存器的高 128 位，避免改动 XmmReg
    // 影响已有的生成代码（它们都按 xmm[i].u64[0/1] 访问）。
    // 规矩（与真机一致）：VEX **128 位**写操作会把高 128 位清零；只有 256 位写才动它。
    alignas(16) uint8_t ymm_hi[16][16];
    bool zf, sf, cf, of, pf, df;
    int64_t mem_bias;
    uint64_t gs_base;   // 伪 TEB 的 guest 地址（gs:[disp] 路由到这里）
    uint64_t fs_base;
};

inline void mew_sitch_note(uint64_t va, X64Ctx* ctx);
inline void mew_sitch_tick(X64Ctx* ctx);
inline void mew_ins_note(uint64_t va, X64Ctx* ctx);
inline void mew_zero_rec_note(uint64_t va, X64Ctx* ctx);
// v79/tlsvec（纯日志）：TLS 里记录向量 {beg,end,cap} 的采样，挂在 MEW_SET_CUR_FN 宏里。
inline void mew_tlsvec_note(uint64_t va, X64Ctx* ctx);
// v75（纯日志）：最近一次已开始解析的 shape 序号 = 0x140b70650 的进入次数，
// 用来把 [zero-rec] 挂到具体某个 shape 上（而不是只有元素下标）。定义在 mew_shape_loop_n 之后。
inline unsigned long long mew_shape_seq();
// v76（纯日志）：0x140b72c40（0x140b74320 的唯一静态调用者）每次进入的 guest 返回地址。
inline void mew_parse_note(uint64_t va, X64Ctx* ctx);
// v76：mew_now_ms 定义在位流探针区之后，但 mew_zero_rec_note / mew_parse_note 在它之前
// 就要用，所以必须先声明（不声明会 use-before-declaration，语法门禁直接红）。
inline unsigned long long mew_now_ms();
// v76：最近一次 shape（0x140b70650 入口）的位流游标。pos−2 就是该 shape 的 tag body
// 起点（v74 的 21/21 条 [shape] 已逐条命中），比 shape 序号可靠得多。
inline int32_t mew_last_shape_pos = -1;
inline unsigned int mew_last_shape_bitpos = 0;
inline unsigned long long mew_last_shape_buf = 0;
inline unsigned long long mew_last_shape_alloc = 0;
// v76：读停标志。**必须在 shims/win32_kernel32.cpp 的 reads_frozen 计算之后写一行**
//   mew_rt_frozen() = reads_frozen;
// 否则它恒为 false，[zero-rec] 的 post_stall 永远是 0（等于没有这个字段）。
inline bool& mew_rt_frozen() { static bool f = false; return f; }


// ===== v48：懒初始化（sitch）自旋锁归因 =====
// 静态扫描：.text 里 `xchg [reg+0x21], al` 共 21 个站点、落在 11 个函数里。
// 0x140a547a0 的形态（逐字节解出）：
//   rcx = this；obj0 = [this]；对象数组 = [[this+8] + 0x38] 的 {+0x28 begin, +0x30 end}
//   每个对象：+0x20 已初始化标志、+0x21 自旋锁字节、[obj] = vtable（+0x10 = init 函数）。
// 触发场景（v46 run 46251274386）：主线程 29 条 [SAMPLE] 里 25 条停在 0x140a54837
//   （0x140a547a0 里 xchg [rbx+0x21],al 的重试点）约 1000 秒不前进；同时一个 worker
//   在 cv=0x1413c62e8 上 76 万次超时轮询。这里只取证、不改语义：
//   谁拿着锁（w21=1 的对象）、它的 init 是哪个函数（vtbl+0x10）、是否同线程重入自锁。
// 默认关闭（MEW_SITCH_DUMP=1 才开），关掉时每个函数入口只多一次缓存布尔判断。
inline bool mew_sitch_on() {
    static bool v = [] {
        const char* e = std::getenv("MEW_SITCH_DUMP");
        return (e && e[0] && e[0] != '0');
    }();
    return v;
}
inline bool mew_sitch_family(uint64_t va) {
    static const uint64_t kV[] = {
        0x140753a90ull, 0x14082c510ull, 0x140971e60ull, 0x140974720ull,
        0x14098cf20ull, 0x140a2f892ull, 0x140a4a1b2ull, 0x140a4a22aull,
        0x140a54340ull, 0x140a547a0ull, 0x140b760e2ull};
    for (size_t k = 0; k < sizeof(kV) / sizeof(kV[0]); ++k)
        if (va == kV[k]) return true;
    return false;
}
inline uint64_t mew_thread_tag() {
    // 每线程唯一标签：取一个 thread_local 变量的地址，不依赖 pthread、不加锁。
    static thread_local char anchor;
    return (uint64_t)(uintptr_t)&anchor;
}
inline int64_t mew_sitch_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}
struct MewSitchRec { uint64_t va; uint64_t self; uint64_t rsp; uint64_t thr; int64_t ms; };
inline MewSitchRec* mew_sitch_recs() { static MewSitchRec r[8]; return r; }
inline int& mew_sitch_nrec() { static int n = 0; return n; }
inline uint64_t mew_sitch_read(X64Ctx* ctx, uint64_t addr) {
    if (!addr) return 0;
    if (!guest_mapped(addr, 8)) return 0;
    uint64_t v = 0;
    const void* src = (const void*)(uintptr_t)(addr + ctx->mem_bias);
    std::memcpy(&v, src, 8);
    return v;
}
inline void mew_sitch_note(uint64_t va, X64Ctx* ctx) {
    if (!mew_sitch_on()) return;
    if (!ctx) return;
    if (!mew_sitch_family(va)) return;
    // 同线程重入：栈上还有指向本函数体内（range 0x300）的返回地址 = 自己攥着自己的锁
    bool reenter = false;
    if (ctx->rsp > 0x10000ull && ctx->rsp < 0x7fffffff0000ull) {
        for (int i = 0; i < 64; ++i) {
            const uint64_t a = ctx->rsp + (uint64_t)i * 8ull;
            if (!guest_mapped(a, 8)) break;
            uint64_t w = 0;
            const void* sp = (const void*)(uintptr_t)(a + ctx->mem_bias);
            std::memcpy(&w, sp, 8);
            if (!(w > va)) continue;
            if (w < va + 0x300ull) { reenter = true; break; }
        }
    }
    static int re_logged = 0;
    if (reenter && re_logged++ < 16)
        std::fprintf(stderr, "[sitch] REENTER va=0x%llx this=0x%llx rsp=0x%llx thr=0x%llx (同线程嵌套)\n",
                     (unsigned long long)va, (unsigned long long)ctx->rcx,
                     (unsigned long long)ctx->rsp, (unsigned long long)mew_thread_tag());
    MewSitchRec* r = mew_sitch_recs();
    int n = mew_sitch_nrec();
    int slot = -1;
    for (int i = 0; i < n; ++i) if (r[i].va == va) { slot = i; break; }
    if (slot < 0) {
        // 0x140a547a0 是这次要抓的那个（rcx=this、[this]=首个对象），固定占 0 号槽：
        // 11 个 VA 抢 8 个槽，不固定就会被别的站点的垃圾记录挤掉。
        if (va == 0x140a547a0ull) {
            slot = 0;
            if (!(n > 0)) mew_sitch_nrec() = 1;
        } else {
            if (!(n < 8)) return;      // 满了就不记新 VA
            slot = n;
            mew_sitch_nrec() = n + 1;
        }
    }
    r[slot].va = va;
    r[slot].self = ctx->rcx;
    r[slot].rsp = ctx->rsp;
    r[slot].thr = mew_thread_tag();
    r[slot].ms = mew_sitch_ms();
}
inline void mew_sitch_dump_one(X64Ctx* ctx, const MewSitchRec& r) {
    // v84/小肥鱼：入口 rsp 指向返回地址，读它就知道是谁把这个 this 传进来的。
    // 之所以要它：`[sitch]` 与 `[fn]` 都不打 ret，430 条 0x140a54340 的调用者无从追。
    const uint64_t ret = mew_sitch_read(ctx, r.rsp);
    const uint64_t obj0 = mew_sitch_read(ctx, r.self);
    const uint64_t vt0 = mew_sitch_read(ctx, obj0);
    const uint64_t w20 = mew_sitch_read(ctx, obj0 + 0x20);
    const uint64_t w21 = mew_sitch_read(ctx, obj0 + 0x21);
    const uint64_t initp = mew_sitch_read(ctx, vt0 + 0x10);
    std::fprintf(stderr,
                 "[sitch] va=0x%llx this=0x%llx rsp=0x%llx thr=0x%llx obj0=0x%llx w20=%llu w21=%llu "
                 "vtbl=0x%llx init=0x%llx ret=0x%llx\n",
                 (unsigned long long)r.va, (unsigned long long)r.self,
                 (unsigned long long)r.rsp, (unsigned long long)r.thr, (unsigned long long)obj0,
                 (unsigned long long)(w20 & 0xffull), (unsigned long long)(w21 & 0xffull),
                 (unsigned long long)vt0, (unsigned long long)initp, (unsigned long long)ret);
    const uint64_t p = mew_sitch_read(ctx, r.self + 8);
    if (!p) return;
    const uint64_t q = mew_sitch_read(ctx, p + 0x38);
    if (!q) return;
    const uint64_t b = mew_sitch_read(ctx, q + 0x28);
    const uint64_t e = mew_sitch_read(ctx, q + 0x30);
    if (!b || !e || !(b < e)) return;
    uint64_t cnt = (e - b) / 8ull;
    if (!(cnt < 33ull)) cnt = 32;
    std::fprintf(stderr, "[sitch]   vec=0x%llx n=%llu\n",
                 (unsigned long long)q, (unsigned long long)cnt);
    for (uint64_t i = 0; i < cnt; ++i) {
        const uint64_t o = mew_sitch_read(ctx, b + i * 8ull);
        if (!o) continue;
        const uint64_t vt = mew_sitch_read(ctx, o);
        const uint64_t x20 = mew_sitch_read(ctx, o + 0x20);
        const uint64_t x21 = mew_sitch_read(ctx, o + 0x21);
        std::fprintf(stderr,
                     "[sitch]   [%llu] obj=0x%llx w20=%llu w21=%llu vtbl=0x%llx init=0x%llx\n",
                     (unsigned long long)i, (unsigned long long)o,
                     (unsigned long long)(x20 & 0xffull), (unsigned long long)(x21 & 0xffull),
                     (unsigned long long)vt,
                     (unsigned long long)mew_sitch_read(ctx, vt + 0x10));
    }
}
inline void mew_sitch_tick(X64Ctx* ctx) {
    static uint32_t c = 0;
    if ((++c & 0xfffull) != 0) return;
    if (!mew_sitch_on()) return;
    if (!ctx) return;
    const int n = mew_sitch_nrec();
    if (!n) return;
    static int64_t last = 0;
    const int64_t now = mew_sitch_ms();
    if (last && !(now - last > 1000)) return;   // 每秒一行，量可控
    last = now;
    for (int i = 0; i < n; ++i) mew_sitch_dump_one(ctx, mew_sitch_recs()[i]);
}


// ===== v49：map 插入点取证（谁给了 size = -2^31） =====
// 0x140123a00 是 std::_Hash 的插入路径，入口约定（逐字节解出）：
//   rcx = map、rdx = code（哈希前的 tag）、r8 = &std::string(key)
//   key 对象：+0x10 = _Mysize、+0x18 = _Myres；_Myres > 15 时 [key] 才是堆指针。
// v47（run 46256653391）在这里拿到 0xffffffff80000000，即 size = -2^31：
//   cvtsi2ss(-2^31) / 1.0f → cvttss2si 得 INT_MIN → 符号扩展 → 0x140062450
//   把它当 2^63 量级 → throw length_error("invalid hash bucket count")。
// 这里只在 size 为负或大得离谱时打一行（默认开，命中上限 20 行），
// 目的是把「哪把 key、哪段字节、哪个返回点」钉死。
inline bool mew_ins_on() {
    static bool v = [] {
        const char* e = std::getenv("MEW_INS_DUMP");
        return !(e && e[0] == '0');
    }();
    return v;
}
inline uint64_t mew_ins_read64(X64Ctx* ctx, uint64_t addr) {
    if (!addr) return 0;
    if (!guest_mapped(addr, 8)) return 0;
    uint64_t v = 0;
    const void* p = (const void*)(uintptr_t)(addr + ctx->mem_bias);
    std::memcpy(&v, p, 8);
    return v;
}
inline void mew_ins_note(uint64_t va, X64Ctx* ctx) {
    if (!mew_ins_on()) return;
    if (!ctx) return;
    if (va != 0x140123a00ull) return;
    const uint64_t map = ctx->rcx;
    const uint64_t key = ctx->r8;
    const uint64_t code = ctx->rdx;
    const uint64_t size = mew_ins_read64(ctx, key + 0x10);
    const bool neg = (size & 0x8000000000000000ull) != 0;
    if (!neg) {
        if (!(size > 1000000ull)) return;
    }
    static int n = 0;
    if (n >= 20) return;
    ++n;
    const uint64_t cap = mew_ins_read64(ctx, key + 0x18);
    uint64_t data = key;
    if (cap > 15ull) data = mew_ins_read64(ctx, key);
    std::fprintf(stderr,
                 "[ins] #%d map=0x%llx key=0x%llx size=0x%llx cap=0x%llx code=0x%llx "
                 "ret=0x%llx thr=0x%llx\n",
                 n, (unsigned long long)map, (unsigned long long)key,
                 (unsigned long long)size, (unsigned long long)cap,
                 (unsigned long long)code, (unsigned long long)mew_guest_ret(ctx),
                 (unsigned long long)mew_thread_tag());
    std::fprintf(stderr, "[ins]   data=0x%llx bytes:",
                 (unsigned long long)data);
    for (int i = 0; i < 32; ++i) {
        const uint64_t a = data + (uint64_t)i;
        if (!guest_mapped(a, 1)) break;
        uint8_t b = 0;
        const void* p = (const void*)(uintptr_t)(a + ctx->mem_bias);
        std::memcpy(&b, p, 1);
        std::fprintf(stderr, " %02x", (unsigned)b);
    }
    std::fprintf(stderr, "\n");
}

// 函数入口帧快照：占位指令（UNIMPL_INSN）让函数"提前 return"时，
// 会把 epilogue 整段跳过 —— rsp 不平、rbx/rbp/rsi/rdi/r12-r15 停在被改写后的值。
// 实测代价：__acrt_initialize_locks 清空 rbx 后撞到占位直接返回，
// 调用方 __acrt_execute_initializers 的 `add rbx,0x10; mov rax,[rbx]` 就读到 [0x10] 崩掉。
// 因此占位返回前必须把入口帧原样恢复，保证 ABI 干净。
struct FnEntryFrame {
    uint64_t rsp, rbx, rbp, rsi, rdi, r12, r13, r14, r15;
    bool valid;
};
inline FnEntryFrame& fn_entry_frame() {
    static thread_local FnEntryFrame f{};
    return f;
}
inline void restore_entry_frame(X64Ctx* c) {
    const FnEntryFrame& f = fn_entry_frame();
    if (!f.valid || !c) return;
    c->rsp = f.rsp;
    c->rbx = f.rbx;
    c->rbp = f.rbp;
    c->rsi = f.rsi;
    c->rdi = f.rdi;
    c->r12 = f.r12;
    c->r13 = f.r13;
    c->r14 = f.r14;
    c->r15 = f.r15;
}


using RecompFn = void (*)(X64Ctx*);

inline std::unordered_map<uint64_t, RecompFn>& g_dispatch_table() {
    static std::unordered_map<uint64_t, RecompFn> tbl;
    return tbl;
}

inline std::vector<uint64_t>& dispatch_vas() {
    static std::vector<uint64_t> v;
    return v;
}

inline void register_recomp_fn(uint64_t guest_va, RecompFn fn) {
    g_dispatch_table()[guest_va] = fn;
    dispatch_vas().push_back(guest_va);
}

inline void init_dispatch_diag() {
    auto& v = dispatch_vas();
    std::sort(v.begin(), v.end());
}

static inline bool mew_unimpl_continue() {
    static int cached = -1;
    if (cached < 0) { const char* v = std::getenv("MEW_UNIMPL_CONTINUE"); cached = (v && v[0] == '1') ? 1 : 0; }
    return cached == 1;
}

static inline bool mew_safe_mem() {
    static int cached = -1;
    if (cached < 0) { const char* v = std::getenv("MEW_SAFE_MEM"); cached = (v && v[0] == '1') ? 1 : 0; }
    return cached == 1;
}

// 命中未映射内存就停：run 46144294316 的 20 条 [SAFE] 全是「打一行、返回 0、继续跑」，
// 谁是真凶看不出来。MEW_SAFE_MEM_ABORT=1 时打完第一现场就 _Exit(86)，
// 用一个明确的退出码换来「第一条就是第一条」。
static inline bool mew_safe_mem_abort() {
    static int cached = -1;
    if (cached < 0) { const char* v = std::getenv("MEW_SAFE_MEM_ABORT"); cached = (v && v[0] == '1') ? 1 : 0; }
    return cached == 1;
}

// [watch] 预算从「所有地址共用 240」改成「每地址独立」，并可用 MEW_WATCH_N 调
// （默认 240，0 = 不封顶）。共用预算时读侧会先打满 240，之后整段读侧全瞎 ——
// run 46138348266 之前好几轮都是拿半截数据下的结论。
static inline int mew_watch_budget() {
    static int cached = -1;
    if (cached < 0) {
        const char* e = std::getenv("MEW_WATCH_N");
        int n = e ? std::atoi(e) : 240;
        cached = (n <= 0) ? 0 : n;
    }
    return cached;
}

static inline bool mew_watch_allow(uint64_t addr) {
    // 永不析构：真线程下 ExitProcess -> std::exit 时静态对象若已析构，这里会崩
    // （与 mew_api_hit 里那个坑同源）。
    static std::unordered_map<uint64_t, int>* m = new std::unordered_map<uint64_t, int>();
    const int cap = mew_watch_budget();
    if (cap == 0) return true;
    int& n = (*m)[addr];
    return n++ < cap;
}

// v94：dispatch miss 全量统计。record_missing_entry 只把 .text 范围内的目标写进
// discovered_entries.txt，镜像外的垃圾目标（0x82…/0xa9… 这类）一条都不落盘，
// 事后无法统计「到底伪造了多少次返回」。定义在 MewFuncSlot 之后。
inline void mew_note_dispatch_miss(unsigned long long va, unsigned long long caller);
inline std::atomic<unsigned long long>& mew_faked_returns();

inline void record_missing_entry(uint64_t target_va, uint64_t caller_fn) {
    if (target_va >= 0x140001000ULL && target_va < 0x140e3f000ULL) {
        if (FILE* fp = std::fopen("discovered_entries.txt", "a")) {
            std::fprintf(fp, "0x%llx # caller=0x%llx\n",
                         (unsigned long long)target_va, (unsigned long long)caller_fn);
            std::fclose(fp);
        }
    }
    // v94：不做范围过滤 —— 镜像外的目标正是要统计的对象。
    mew_note_dispatch_miss((unsigned long long)target_va, (unsigned long long)caller_fn);
}

// 合成地址（0x5000000xx）调用追踪钩子：post=0 调用前，post=1 调用后。
using ApiTraceHook = void (*)(uint64_t, X64Ctx*, int);
inline ApiTraceHook& api_trace_hook() {
    static ApiTraceHook h = nullptr;
    return h;
}

// ABI 守卫：Win64 规定 rbx/rbp/rsi/rdi/r12-r15 由被调方保存恢复。
// 若某个转译函数或垫片没恢复，上层循环（例如 __acrt_execute_initializers 的
// `mov rax,[rbx]` / `add rbx,0x10`）就会读到垃圾地址。
inline bool mew_abi_guard_on() {
    static int v = [] { const char* e = std::getenv("MEW_ABI_GUARD"); return (e && e[0] == '1') ? 1 : 0; }();
    return v == 1;
}

// v101：当前函数内「首次被破坏的 callee-saved」记录（thread_local）。
// 目的：边界修复会在返回前把寄存器改回去，所以只看 [ret] 的出口值永远看不到破损；
// 这里在 abi_check 发现 reg_bad 的当下就记下来，[ret] 时带出去。
struct AbiBadRec {
    uint64_t fn = 0;        // 发生破坏的那个 guest 函数（caller）
    uint32_t mask = 0;      // bit0 rbx, bit1 rbp, bit2 rsi, bit3 rdi, bit4 r12, bit5 r13, bit6 r14, bit7 r15
    uint64_t cur[4] = {0, 0, 0, 0};    // 破坏后的 r12..r15
    uint64_t snap[4] = {0, 0, 0, 0};   // 应有的 r12..r15
};
inline AbiBadRec& abi_bad_rec() { static thread_local AbiBadRec r; return r; }

struct AbiSnapshot {
    uint64_t rbx, rbp, rsi, rdi, r12, r13, r14, r15, rsp;
};
inline AbiSnapshot abi_snap(const X64Ctx* c) {
    return AbiSnapshot{c->rbx, c->rbp, c->rsi, c->rdi, c->r12, c->r13, c->r14, c->r15, c->rsp};
}
inline void abi_check(X64Ctx* c, const AbiSnapshot& s, uint64_t target, uint64_t caller);

// MEW_STACK_REPAIR=1：调用边界强制平衡模拟栈。
// 实测存在 rsp 逐层漏 8 字节（-8/-24/-48/-64），会让 MSVC 的 stack cookie
// （xor rsp）校验失败 → __fastfail(2)。修复前先用它把执行流推过去。
inline bool mew_stack_repair_on() {
    static int v = [] { const char* e = std::getenv("MEW_STACK_REPAIR"); return (e && e[0] == '1') ? 1 : 0; }();
    return v == 1;
}

// v84/小肥鱼：rsp 偏差 d 的分布（纯观测）。这个函数在每个调用边界都会进来，
// 只做整数比较、不加锁、不改 rsp。每 100 万次打一行，最多 40 行。
// 为什么需要：`delta=0` 只有 3 条样本，判不了「ret 已平衡」该不该算违规。
inline void mew_rsp_delta_note(long long d) {
    static unsigned long long n = 0, c_zero = 0, c_d8 = 0, c_pos = 0, c_neg = 0, c_huge = 0;
    static long long mn = 0, mx = 0;
    static bool first = true;
    static int rows = 0;
    ++n;
    if (d == 0) ++c_zero;
    else if (d == 8) ++c_d8;
    else if (d > 0) ++c_pos;
    else if (d >= -4096) ++c_neg;
    else ++c_huge;
    if (first) { mn = d; mx = d; first = false; }
    else { if (d < mn) mn = d; if (d > mx) mx = d; }
    if ((n % 1000000ull) == 0 && rows++ < 40)
        std::fprintf(stderr,
                     "[rsp-delta] n=%llu zero=%llu d8=%llu pos=%llu neg=%llu huge=%llu "
                     "min=%lld max=%lld\n",
                     n, c_zero, c_d8, c_pos, c_neg, c_huge, mn, mx);
}

// 调用点用：期望返回后 rsp == 调用前的 rsp + push 的数量（direct call 压 1 个）
inline void abi_guard_after_call(X64Ctx* ctx, const AbiSnapshot& s, uint64_t target, uint64_t caller,
                                 long long expect_delta) {
    if (mew_stack_repair_on()) {
        long long d = (long long)(ctx->rsp - s.rsp);
        mew_rsp_delta_note(d);
        if (d != expect_delta) {
            static int fixed = 0;
            if (fixed++ < 40)
                std::fprintf(stderr, "[rsp-repair] target=0x%llx caller=0x%llx delta=%lld -> %lld\n",
                             (unsigned long long)target, (unsigned long long)caller, d, expect_delta);
            ctx->rsp = s.rsp + (uint64_t)expect_delta;
        }
    }
    abi_check(ctx, s, target, caller);
}

inline void abi_check(X64Ctx* c, const AbiSnapshot& s, uint64_t target, uint64_t caller) {
    static int logged = 0;
    static int repaired = 0;
    const long long dsp = (long long)(c->rsp - s.rsp);
    const bool reg_bad = c->rbx != s.rbx || c->rbp != s.rbp || c->rsi != s.rsi || c->rdi != s.rdi ||
                         c->r12 != s.r12 || c->r13 != s.r13 || c->r14 != s.r14 || c->r15 != s.r15;
    // 调用边界恢复 callee-saved 是 x64 ABI 的**硬保证**（rbx/rbp/rsi/rdi/r12-r15 由被调方
    // 负责恢复），所以按快照写回**等价于严格执行 ABI**，不改变语义。
    // 需要它的原因：我们在「跨 fragment / 共享序言尾声」这类边界上偶尔恢复不全——
    // 实测 0x140386180 返回时 rsi/rdi 被下游覆盖（rsi:0x10013eb0->0x1413c60c8、
    // rdi:0x100021a0->0x200），把 caller 的循环指针毁掉，于是插入循环无限跑
    // （map size 一路涨到 65/223 才被 timeout 掐掉）。
    // 跟着 MEW_STACK_REPAIR 开关走：线上实验阶段默认开，修复完边界问题可以关掉验证。
    if (reg_bad) {
        AbiBadRec& r = abi_bad_rec();
        if (r.fn != caller) { r = AbiBadRec{}; r.fn = caller; }
        uint32_t m = 0;
        if (c->rbx != s.rbx) m |= 1u;
        if (c->rbp != s.rbp) m |= 2u;
        if (c->rsi != s.rsi) m |= 4u;
        if (c->rdi != s.rdi) m |= 8u;
        if (c->r12 != s.r12) { m |= 16u; r.cur[0] = c->r12; r.snap[0] = s.r12; }
        if (c->r13 != s.r13) { m |= 32u; r.cur[1] = c->r13; r.snap[1] = s.r13; }
        if (c->r14 != s.r14) { m |= 64u; r.cur[2] = c->r14; r.snap[2] = s.r14; }
        if (c->r15 != s.r15) { m |= 128u; r.cur[3] = c->r15; r.snap[3] = s.r15; }
        r.mask |= m;
    }
    if (reg_bad && mew_stack_repair_on()) {
        if (repaired++ < 40)
            std::fprintf(stderr,
                "[abi-repair] target=0x%llx caller=0x%llx 恢复 callee-saved "
                "rbx:0x%llx->0x%llx rsi:0x%llx->0x%llx rdi:0x%llx->0x%llx rbp:0x%llx->0x%llx "
                "r12:0x%llx->0x%llx r13:0x%llx->0x%llx r14:0x%llx->0x%llx r15:0x%llx->0x%llx\n",
                (unsigned long long)target, (unsigned long long)caller,
                (unsigned long long)c->rbx, (unsigned long long)s.rbx,
                (unsigned long long)c->rsi, (unsigned long long)s.rsi,
                (unsigned long long)c->rdi, (unsigned long long)s.rdi,
                (unsigned long long)c->rbp, (unsigned long long)s.rbp,
                (unsigned long long)c->r12, (unsigned long long)s.r12,
                (unsigned long long)c->r13, (unsigned long long)s.r13,
                (unsigned long long)c->r14, (unsigned long long)s.r14,
                (unsigned long long)c->r15, (unsigned long long)s.r15);
        c->rbx = s.rbx; c->rbp = s.rbp; c->rsi = s.rsi; c->rdi = s.rdi;
        c->r12 = s.r12; c->r13 = s.r13; c->r14 = s.r14; c->r15 = s.r15;
    }
    if (logged > 40) return;
    const bool bad = reg_bad || (dsp != 0 && dsp != 8);
    if (!bad) return;
    ++logged;
    call_trace().dump("abi-violation");
    std::fprintf(stderr,
        "[ABI VIOLATION] target=0x%llx caller=0x%llx rbx:0x%llx->0x%llx rsi:0x%llx->0x%llx "
        "rdi:0x%llx->0x%llx rbp:0x%llx->0x%llx rsp_delta=%lld\n",
        (unsigned long long)target, (unsigned long long)caller,
        (unsigned long long)s.rbx, (unsigned long long)c->rbx,
        (unsigned long long)s.rsi, (unsigned long long)c->rsi,
        (unsigned long long)s.rdi, (unsigned long long)c->rdi,
        (unsigned long long)s.rbp, (unsigned long long)c->rbp, dsp);
}

// is_call=true 表示这是 call（调用方已经 push 了模拟返回地址）；
// 目标若是合成地址上的垫片，垫片不会执行 ret，必须由这里补一次 rsp += 8，
// 否则返回地址永久留在栈上，调用方的 add rsp,0x20 / pop rbx 全部错位。
// 观测某个调用方发出的每一次间接调用（用于看清初始化器循环的完整顺序）
inline uint64_t mew_trace_caller() {
    static uint64_t v = [] {
        const char* e = std::getenv("MEW_TRACE_CALLER");
        return e ? (uint64_t)std::strtoull(e, nullptr, 0) : 0ULL;
    }();
    return v;
}

// 返回点观测：MEW_TRACE_FN 指定的函数在 ret 前打印 rbx/rsi/rdi/rsp
inline void mew_ret_trace(X64Ctx* c) {
    if (!c) return;
    if (!mew_trace_match(cur_fn_va())) return;
    static int n = 0;
    if (n++ > 60) return;
    std::fprintf(stderr,
                 "[ret] fn=0x%llx rbx=0x%llx rsi=0x%llx rdi=0x%llx rbp=0x%llx "
                 "r12=0x%llx r13=0x%llx r14=0x%llx r15=0x%llx rsp=0x%llx rax=0x%llx\n",
                 (unsigned long long)cur_fn_va(), (unsigned long long)c->rbx,
                 (unsigned long long)c->rsi, (unsigned long long)c->rdi,
                 (unsigned long long)c->rbp,
                 (unsigned long long)c->r12, (unsigned long long)c->r13,
                 (unsigned long long)c->r14, (unsigned long long)c->r15,
                 (unsigned long long)c->rsp, (unsigned long long)c->rax);
    {
        AbiBadRec& r = abi_bad_rec();
        if (r.fn && r.fn == cur_fn_va() && r.mask) {
            // 只打被置位的寄存器：mask bit0..3 = rbx/rbp/rsi/rdi，bit4..7 = r12..r15。
            // 固定打四个会把没坏的那个也写出来（0x0->0x0），容易被读成“它变了”。
            std::fprintf(stderr, "[ret-bad] fn=0x%llx mask=0x%x", (unsigned long long)r.fn, (unsigned)r.mask);
            if (r.mask & 16u) std::fprintf(stderr, " r12:0x%llx->0x%llx",
                                           (unsigned long long)r.cur[0], (unsigned long long)r.snap[0]);
            if (r.mask & 32u) std::fprintf(stderr, " r13:0x%llx->0x%llx",
                                           (unsigned long long)r.cur[1], (unsigned long long)r.snap[1]);
            if (r.mask & 64u) std::fprintf(stderr, " r14:0x%llx->0x%llx",
                                           (unsigned long long)r.cur[2], (unsigned long long)r.snap[2]);
            if (r.mask & 128u) std::fprintf(stderr, " r15:0x%llx->0x%llx",
                                            (unsigned long long)r.cur[3], (unsigned long long)r.snap[3]);
            if (r.mask & 1u) std::fprintf(stderr, " rbx-bad");
            if (r.mask & 2u) std::fprintf(stderr, " rbp-bad");
            if (r.mask & 4u) std::fprintf(stderr, " rsi-bad");
            if (r.mask & 8u) std::fprintf(stderr, " rdi-bad");
            std::fprintf(stderr, "\n");
            r = AbiBadRec{};
        }
    }
}
#define MEW_RET_TRACE(CTX) mew_ret_trace(CTX)

inline bool tracer_note(bool on, uint64_t target, bool is_call, uint64_t rsp0, uint64_t rbx0) {
    static int n = 0;
    if (!on || n >= 40) return false;
    std::fprintf(stderr, "[disp#%02d] target=0x%llx is_call=%d rsp_in=0x%llx rbx_in=0x%llx\n",
                 n + 1, (unsigned long long)target, (int)is_call,
                 (unsigned long long)rsp0, (unsigned long long)rbx0);
    ++n;
    return true;
}
inline void tracer_done(bool on, uint64_t target, X64Ctx* c) {
    if (!on || !c) return;
    std::fprintf(stderr, "        -> done target=0x%llx rsp_out=0x%llx rbx=0x%llx rsi=0x%llx rdi=0x%llx\n",
                 (unsigned long long)target, (unsigned long long)c->rsp,
                 (unsigned long long)c->rbx, (unsigned long long)c->rsi,
                 (unsigned long long)c->rdi);
}

// ---- 间接调用环形缓冲（MEW_TRACE_IND=1）----
// 为什么不是「前 300 行」：卡死发生在 29 分钟之后，前 300 行全被开头几分钟的
// 普通间接调用占满，反而拿不到卡死那一次。这里只保留**最后 64 条**，
// 由 mew_ind_dump() 在 timeout/崩溃时吐出来。
struct IndRec { uint64_t target, caller; uint8_t is_call, in_tbl; };
inline IndRec* mew_ind_ring() {
    static IndRec buf[64];
    return buf;
}
inline uint64_t& mew_ind_head() {
    static uint64_t h = 0;
    return h;
}
inline void mew_ind_note(uint64_t target, uint64_t caller, bool is_call, bool in_tbl) {
    IndRec* b = mew_ind_ring();
    const uint64_t h = mew_ind_head();
    b[h & 63].target = target;
    b[h & 63].caller = caller;
    b[h & 63].is_call = is_call ? 1 : 0;
    b[h & 63].in_tbl = in_tbl ? 1 : 0;
    mew_ind_head() = h + 1;
}
inline void mew_ind_dump() {
    const uint64_t h = mew_ind_head();
    if (!h) return;
    const uint64_t n = h < 64 ? h : 64;
    std::fprintf(stderr, "[indring] 最近 %llu 条间接调用/跳转（共 %llu 条）:\n",
                 (unsigned long long)n, (unsigned long long)h);
    for (uint64_t i = 0; i < n; ++i) {
        const IndRec& r = mew_ind_ring()[(h - n + i) & 63];
        std::fprintf(stderr, "[indring] target=0x%llx caller=0x%llx is_call=%d in_tbl=%d\n",
                     (unsigned long long)r.target, (unsigned long long)r.caller,
                     (int)r.is_call, (int)r.in_tbl);
    }
    std::fflush(stderr);
}

// 前置声明（这一版又被覆盖丢过一次，别删）：dispatch_indirect 的「未绑定 IAT 槽」
// 分支要用 guest_mapped / mem_read，它们的定义在本文件更后面。
inline bool guest_mapped(uint64_t addr, size_t n);
template <typename T>
inline T mem_read(X64Ctx* ctx, uint64_t guest_addr);

inline void dispatch_indirect(uint64_t target_va, X64Ctx* ctx, bool is_call = false) {
    const bool trace_this = mew_trace_caller() && cur_fn_va() == mew_trace_caller();
    const uint64_t t_rsp0 = ctx ? ctx->rsp : 0;
    const uint64_t t_rbx0 = ctx ? ctx->rbx : 0;
    const bool t_hit = tracer_note(trace_this, target_va, is_call, t_rsp0, t_rbx0);
    (void)t_hit;
    auto& tbl = g_dispatch_table();
    auto it = tbl.find(target_va);

    // probe-v87-tagfix：低位标记归一化。
    // MSVC 的成员函数指针指向虚函数时低位置 1（PMF 编码），运行时会把
    // `真实入口 | 1` 丢进 dispatch_indirect；dispatch 表按 16B 对齐的真实
    // 入口建，原值直查必 miss。v83 的 [FATAL] 0x140035bd1
    // (nearest_lo=0x140035bd0 delta=1) 就是这一类。
    // x64 函数至少 16B 对齐，`& ~3` 不会误伤真实入口。
    static uint64_t n_tagfix = 0;
    if (it == tbl.end() && (target_va & 3ULL) != 0) {
        auto it_base = tbl.find(target_va & ~(uint64_t)3);
        if (it_base != tbl.end()) {
            it = it_base;
            const uint64_t c = ++n_tagfix;
            if (c <= 20 || c % 100000 == 0)
                std::fprintf(stderr,
                             "[tagfix] #%llu orig=0x%llx base=0x%llx in_fn=0x%llx\n",
                             (unsigned long long)c,
                             (unsigned long long)target_va,
                             (unsigned long long)(target_va & ~(uint64_t)3),
                             (unsigned long long)cur_fn_va());
        }
    }
    // 诊断（MEW_TRACE_IND=1）：把每个间接跳转/调用的**运行时解析目标**打出来。
    // run 46023439342 卡死在 0x140d1f7e4 的 `call qword [rip+0x11fe17]` 上：29 条
    // [SAMPLE] 的 rsp 一模一样，说明卡在那次调用里没返回。槽位 0x140e3f620 在文件里
    // 是字面量 0x12e651a（.reloc 里没有 DIR64），若运行时还是它，目标根本不在镜像里；
    // 若变成了别的地址，那就是我们 loader 的重定位/初始化把它改写了 —— 两种结论要
    // shim 的对象完全不同，所以先把实际值打出来。最多 300 行，避免刷爆日志。
    if (const char* ti = std::getenv("MEW_TRACE_IND")) {
        if (ti[0] == '1') {
            mew_ind_note(target_va, cur_fn_va(), is_call, it != tbl.end());
            static int ind_logged = 0;
            // v94：行数上限可配。MEW_IND_MAX=0 表示不限（排查刷屏时用），
            // 未设置或非法值沿用原来的 20。
            static const int ind_cap = [] {
                const char* e = std::getenv("MEW_IND_MAX");
                if (!e || !e[0]) return 20;
                const long n = std::strtol(e, nullptr, 10);
                return n < 0 ? 20 : (int)n;
            }();
            if (ind_cap == 0 || ind_logged < ind_cap) {
                ++ind_logged;
                std::fprintf(stderr, "[ind] #%d target=0x%llx caller=0x%llx is_call=%d in_tbl=%d\n",
                             ind_logged, (unsigned long long)target_va,
                             (unsigned long long)cur_fn_va(), (int)is_call,
                             (int)(it != tbl.end() ? 1 : 0));
            }
        }
    }
    if (it != tbl.end()) {
        const bool guard = mew_abi_guard_on();
        const uint64_t caller = cur_fn_va();
        AbiSnapshot snap = guard ? abi_snap(ctx) : AbiSnapshot{};
        if (target_va >= 0x500000000ULL && target_va < 0x500100000ULL) {
            if (api_trace_hook()) api_trace_hook()(target_va, ctx, 0);
            it->second(ctx);
            if (guard) abi_check(ctx, snap, target_va, caller);
            if (api_trace_hook()) api_trace_hook()(target_va, ctx, 1);
            // 垫片替代了目标函数体，目标函数本该用 ret 弹一次返回地址；
            // 无论外层是 call 还是尾跳（含 CFG 蹦床 jmp rax），都必须由这里补弹。
            (void)is_call;
            ctx->rsp += 8;
            tracer_done(trace_this, target_va, ctx);
            cur_fn_va() = caller;
            return;
        }
        const uint64_t rsp_in = ctx ? ctx->rsp : 0;
        it->second(ctx);
        if (guard) abi_check(ctx, snap, target_va, caller);
        // 栈纪律兜底（run 45937873457 定的案）：
        //   call 形态：调用方已经 push 了模拟返回地址，被调函数正常收尾会让 rsp 恰好 +8；
        //   尾跳形态：**不要动**。CFG 蹦床（call 0x140dab670 = jmp [slot]）和 TLS 回调
        //   都会让 rsp 合法地偏离入口值——被调代码自己的 ret 会弹掉上一层压的返回地址，
        //   强行拉回等于把那次 pop 抵消掉。实测这样会制造一串「修了又被修回来」的噪声
        //   （[rsp-fix] 成对出现 target=0x140dab670 is_call=1 与 is_call=0）。
        // 被调函数只要中途因为「未实现间接跳转」在收集模式下提前 return，就走不到自己的
        // ret，这 8 字节永久留在栈上：上层函数收尾时 mov rbx,[rsp+0x30] / pop rdi 全部
        // 错位一格，实测 rbx 被读成返回地址 0x140d6a947、rdi 从 0x20 变 0，
        // 随后 lea r9,[r14+rbx*8] 算出 0xa16b57c28，崩在 mov [r9],rdx。
        if (ctx && is_call) {
            const uint64_t want = rsp_in + 8;
            if (ctx->rsp != want) {
                static int rsp_fixed = 0;
                if (rsp_fixed++ < 20)
                    std::fprintf(stderr,
                                 "[rsp-fix] target=0x%llx caller=0x%llx is_call=1 rsp=0x%llx -> 0x%llx\n",
                                 (unsigned long long)target_va, (unsigned long long)caller,
                                 (unsigned long long)ctx->rsp, (unsigned long long)want);
                ctx->rsp = want;
            }
        } else if (ctx && ctx->rsp != rsp_in) {
            static int tail_logged = 0;
            if (tail_logged++ < 10)
                std::fprintf(stderr,
                             "[rsp-tail] target=0x%llx caller=0x%llx 尾跳 rsp 偏离 0x%llx -> 0x%llx（不动）\n",
                             (unsigned long long)target_va, (unsigned long long)caller,
                             (unsigned long long)rsp_in, (unsigned long long)ctx->rsp);
        }
        tracer_done(trace_this, target_va, ctx);
        cur_fn_va() = caller;   // 恢复调用者：否则返回点/SAFE 日志会指到被调函数
        return;
    }
    // 未解析的导入 → 函数指针就是 0，guest 会 `call 0` / `jmp 0`。真机上这是崩溃，
    // 在这个移植里却是**可选功能没实现**的正常表现：steam_api64 是 LoadLibrary +
    // GetProcAddress 动态取的，GetProcAddress 对未知名字返回 0，调用方不判空就直接调
    // （[main] 之后第一道墙，见复盘 0.6 节：SteamInternal_ContextInit / SteamAPI_RunCallbacks）。
    // 所以 target==0 单独处理成「返回 0 的空桩」：call 形态补弹返回地址，然后继续跑。
    // 其它未映射目标仍然是 FATAL —— 那些是「地址算错了」或「真入口没登记」，
    // 静默吞掉会把真正的问题藏起来（thunk 那次就是靠 FATAL 才定案的）。
    if (!target_va) {
        static int null_logged = 0;
        // 带上 ret（guest 栈顶那个返回地址）：没有它就只能知道"哪个函数里"，不知道
        // "哪一条 call"。run 46144294316 的 in_fn=0x1409b5380 就是这样只剩一个函数名，
        // 追不到具体是哪一个导入。ret 是调用点的下一字节，可以直接反查。
        if (null_logged++ < 20)
            std::fprintf(stderr,
                         "[api] indirect call target=0（未解析的导入）in_fn=0x%llx is_call=%d ret=0x%llx sp=0x%llx -> 当作返回 0\n",
                         (unsigned long long)cur_fn_va(), (int)is_call,
                         (unsigned long long)(ctx ? mew_guest_ret(ctx) : 0),
                         (unsigned long long)(ctx ? ctx->rsp : 0));
        // 前三次把调用环尾巴打出来：`call [rsp+0x38]` 这种站点的 0 是谁传下来的，
        // 只有看调用链才知道（run 46047307348 的三次视频初始化失败靠它定位）。
        if (null_logged <= 3) call_trace().dump("null-target");
        if (ctx) {
            ctx->rax = 0;
            if (is_call) ctx->rsp += 8;
        }
        {
            // v104：fake return 的总数已经到 8,891,032，可是这条路径只打前 20 行，
            // 于是「到底是谁在调那个 0」完全看不见。这里按 caller 记一张 8 槽表，
            // 每 100 万次打一行 top3，直接把 8.9M 的来源钉死。
            static std::atomic<unsigned long long> tot{0};
            static std::atomic<unsigned long long> va[8];
            static std::atomic<unsigned long long> nn[8];
            static std::atomic<int> used{0};
            static std::atomic_flag lk = ATOMIC_FLAG_INIT;
            const unsigned long long n0 = tot.fetch_add(1, std::memory_order_relaxed) + 1;
            const uint64_t cf = cur_fn_va();
            while (lk.test_and_set(std::memory_order_acquire)) { }
            int slot = -1;
            const int u = used.load(std::memory_order_relaxed);
            for (int i = 0; i < u; ++i)
                if (va[i].load(std::memory_order_relaxed) == cf) { slot = i; break; }
            if (slot < 0) {
                if (u < 8) { va[u].store(cf); slot = u; used.store(u + 1); }
                else { slot = 7; }
            }
            nn[slot].fetch_add(1, std::memory_order_relaxed);
            unsigned long long s1 = 0, s2 = 0;
            if ((n0 % 1000000ull) == 0) {
                for (int i = 0; i < 8; ++i) {
                    const unsigned long long v = nn[i].load(std::memory_order_relaxed);
                    if (v > s1) { s2 = s1; s1 = v; }
                    else if (v > s2) s2 = v;
                }
            }
            lk.clear(std::memory_order_release);
            if ((n0 % 1000000ull) == 0) {
                std::fprintf(stderr, "[fake-ret] total=%llu top1=%llu top2=%llu overflow=%llu\n",
                             n0, s1, s2,
                             u > 7 ? nn[7].load(std::memory_order_relaxed) : 0ull);
                for (int i = 0; i < 8; ++i) {
                    const unsigned long long v = nn[i].load(std::memory_order_relaxed);
                    if (v) std::fprintf(stderr, "[fake-ret-caller] fn=0x%llx n=%llu\n",
                                        (unsigned long long)va[i].load(std::memory_order_relaxed), v);
                }
            }
        }
        mew_faked_returns().fetch_add(1, std::memory_order_relaxed);   // v94
        tracer_done(trace_this, target_va, ctx);
        return;
    }
    // ---- 未绑定的 IAT 槽（P0-A）------------------------------------------
    // `call qword [0x140e3f620]` 这种槽如果**没被 lifter 枚举到**（延迟导入、或描述符
    // 被跳过），运行期读到的还是文件里的原值：一个指向 IMAGE_IMPORT_BY_NAME 的 RVA
    // （实测 0x12e651a，落在 .rdata）。真值本应是函数指针，于是被当函数调 → FATAL/卡死。
    // 这里把 RVA 反解成 API 名并按「未实现的导入」处理（返回 0、调用形态补弹返回地址），
    // 既不再 abort，也让日志直接报出缺的是哪个 API。
    {
        static const uint64_t kImageBase = 0x140000000ULL;
        // 只把「像映像内 RVA」的值当未绑定 IAT 槽：堆指针(如 0x50934f30)也小于 image base，
        // 用 64 MB 上限把它们排除（实测 RVA 0x12e651a ≈ 19.8 MB）。
        if (ctx && target_va >= 0x1000 && target_va < 0x4000000ULL) {
            char api[128] = {0};
            const uint64_t name_va = kImageBase + target_va + 2;   // 跳过 WORD hint
            if (guest_mapped(name_va, 1)) {
                for (int i = 0; i < 127; ++i) {
                    const char ch = (char)mem_read<uint8_t>(ctx, name_va + (uint64_t)i);
                    if (!ch) break;
                    api[i] = ch;
                }
            }
            static int iat_logged = 0;
            const bool handled = api[0] && mew_call_api_by_name(api, ctx) != 0;
            if (iat_logged++ < 40)
                std::fprintf(stderr,
                             "[iat-unbound] slot_rva=0x%llx api=%s in_fn=0x%llx is_call=%d -> %s\n",
                             (unsigned long long)target_va,
                             api[0] ? api : "<unreadable>",
                             (unsigned long long)cur_fn_va(), (int)is_call,
                             handled ? "调用垫片" : "返回 0");
            // api=<unreadable> 说明目标既不是镜像 RVA 也不是函数指针，而是从栈/堆上
            // 读来的垃圾值（实测 0x58 / 0x2 / 0x50934f30 / 0x7f...）。前三次打调用环。
            if (!api[0] && iat_logged <= 3) call_trace().dump("bad-pointer");
            if (handled) {
                if (is_call) ctx->rsp += 8;   // 与 lifter 改写路径一致：垫片返回后弹掉返回地址
                tracer_done(trace_this, target_va, ctx);
                return;
            }
            ctx->rax = 0;
            if (is_call) ctx->rsp += 8;
            tracer_done(trace_this, target_va, ctx);
            return;
        }
    }
    // 诊断：找最近的下界函数，判断是“函数内偏移”还是“完全在表外”
    auto& v = dispatch_vas();
    auto it2 = std::lower_bound(v.begin(), v.end(), target_va);
    uint64_t near_lo = 0;
    if (it2 != v.begin()) near_lo = *(it2 - 1);
    // 同一个 miss 目标可能出现几十万次（run 45937873457 的二次构建里 0x140dab8c8
    // 重复了 937727 次，单份日志被撑到 112 MB）。只对每个目标打前 3 次完整现场，
    // 之后每 10 万次补一行计数，既保住诊断信息又不让日志爆掉。
    static std::unordered_map<uint64_t, uint64_t> miss_hits;
    const uint64_t hits = ++miss_hits[target_va];
    const bool full = hits <= 3;
    // v85（纯观测）：miss 现场补寄存器与返回地址。
    // 动机：v83（run 46322911868）三条新 miss 全是「数据被当代码指针」——
    //   0x140035bd1 落在空桩 0x140035bd0（ret 0 + cc，被 180 处 call 直接调用、不在任何 .pdata 区间）
    //   的立即数码中间；0xa9cc65d0 与 [sitch] 里的 this 只差 0x10；0x58db56ce41b00000 低 32 位
    //   = 0x41b00000 = float 22.0。in_fn 字段已多次证明不可信（三条里有两条落在 6 字节 IAT 跳转桩上），
    //   所以真正要钉的是「发起这次间接调用的是哪条 call 指令」，即 rsp 处的返回地址。
    // 只读 ctx 与 [rsp]，不写任何东西；ret 未映射时 mew_guest_ret 返回 0。
    // v86：在 v85 的 6 个调用者寄存器之外补 callee-saved。
    // 依据（0x140b8d8b0 的字节级形态）：入口 mov rbx rcx 之后才 mov rcx [rcx+0x20] 并 call rax，
    // 所以 miss 现场的 rbx 就是那个「[obj+0x20] 指向错对象」的 obj 本身；
    // 只打调用者寄存器拿不到对象地址，还得再猜一轮。
    if (full || hits % 100000 == 0)
        std::fprintf(stderr,
                     "[FATAL] Unmapped indirect target: 0x%llx (nearest_lo=0x%llx delta=%lld) in_fn=0x%llx hits=%llu"
                     " rcx=0x%llx rdx=0x%llx rsi=0x%llx rdi=0x%llx r8=0x%llx r9=0x%llx"
                     " rbx=0x%llx rbp=0x%llx r12=0x%llx r13=0x%llx r14=0x%llx r15=0x%llx"
                     " rsp=0x%llx ret=0x%llx\n",
                     static_cast<unsigned long long>(target_va),
                     (unsigned long long)near_lo,
                     (long long)((int64_t)target_va - (int64_t)near_lo),
                     (unsigned long long)cur_fn_va(),
                     (unsigned long long)hits,
                     (unsigned long long)ctx->rcx,
                     (unsigned long long)ctx->rdx,
                     (unsigned long long)ctx->rsi,
                     (unsigned long long)ctx->rdi,
                     (unsigned long long)ctx->r8,
                     (unsigned long long)ctx->r9,
                     (unsigned long long)ctx->rbx,
                     (unsigned long long)ctx->rbp,
                     (unsigned long long)ctx->r12,
                     (unsigned long long)ctx->r13,
                     (unsigned long long)ctx->r14,
                     (unsigned long long)ctx->r15,
                     (unsigned long long)ctx->rsp,
                     (unsigned long long)mew_guest_ret(ctx));
    // 目标落在镜像内、且该地址处是可打印 ASCII 时把字符串打出来：
    // 一眼区分「槽里是名字描述符」和「槽里是游戏数据指针」。
    // run 46051381022 的 `Unmapped indirect target: 0x140efc4ac` 查下去就是 ".rdata 里的 \"OK\""
    // —— 说明 SDL 弹窗函数把一个**指向字符串的指针**当函数调了，不是普通野指针。
    if (full && ctx && target_va >= 0x140000000ULL && target_va < 0x141570000ULL &&
        guest_mapped(target_va, 2)) {
        char txt[48];
        int n = 0;
        for (; n < 47; ++n) {
            const uint8_t ch = mem_read<uint8_t>(ctx, target_va + (uint64_t)n);
            if (ch < 32 || ch > 126) break;
            txt[n] = (char)ch;
        }
        txt[n] = 0;
        if (n >= 2) std::fprintf(stderr, "[FATAL]   该地址处是字符串 \"%s\"\n", txt);
    }
    // v95：目标落在 guest 堆池内（0x10000000..0xF8000000）时，说明被当函数调的是
    // **堆里的数据指针**，不是漏翻译的函数（v83/v84 那几条 FATAL 全落在这个区间）。
    // 两个已知现场的取指形状：
    //   0x140b8d8b0: mov rcx,[r8+0x20] ; mov rax,[rcx] ; mov rcx,[rcx+0x18] ; call rax
    //   0x140b8d920: mov rax,[rbp+0x10] ; mov rcx,[rbp+0x18] ; call rax
    // 所以「提供指针的对象」在 rbx 或 rbp 里，指针槽在 +0x20 / +0x10。这里把
    // rbx/rbp/rsi/rdi 各 6 个 qword 打出来，再对 +0x20 做一次二级解引用，
    // 就能直接看到「槽里到底是什么、它右边邻居是什么」。每个地址先 guest_mapped，
    // 读不到打 ??，绝不让诊断自己再崩一次（这段跑在信号/FASTFAIL 现场）。
    if (full && ctx && target_va >= 0x10000000ULL && target_va < 0xF8000000ULL) {
        const uint64_t regs[4] = {
            (uint64_t)ctx->rbx, (uint64_t)ctx->rbp, (uint64_t)ctx->rsi, (uint64_t)ctx->rdi };
        const char* rname[4] = { "rbx", "rbp", "rsi", "rdi" };
        for (int ri = 0; ri < 4; ++ri) {
            const uint64_t base = regs[ri];
            if (!base) continue;
            std::fprintf(stderr, "[FATAL]   heap-src %s=0x%llx",
                         rname[ri], (unsigned long long)base);
            for (int k = 0; k < 6; ++k) {
                const uint64_t a = base + (uint64_t)k * 8u;
                if (guest_mapped(a, 8))
                    std::fprintf(stderr, " +0x%x=0x%llx", k * 8,
                                 (unsigned long long)mem_read<uint64_t>(ctx, a));
                else
                    std::fprintf(stderr, " +0x%x=??", k * 8);
            }
            std::fprintf(stderr, "\n");
            // 二级：+0x20 若可读，把它指向处的前 4 个 qword 也打出来
            const uint64_t slot = base + 0x20u;
            if (guest_mapped(slot, 8)) {
                const uint64_t p = mem_read<uint64_t>(ctx, slot);
                if (p && guest_mapped(p, 0x20)) {
                    std::fprintf(stderr, "[FATAL]   heap-src   [%s+0x20]=0x%llx ->",
                                 rname[ri], (unsigned long long)p);
                    for (int k = 0; k < 4; ++k) {
                        const uint64_t a = p + (uint64_t)k * 8u;
                        if (guest_mapped(a, 8))
                            std::fprintf(stderr, " [p+0x%x]=0x%llx", k * 8,
                                         (unsigned long long)mem_read<uint64_t>(ctx, a));
                        else
                            std::fprintf(stderr, " [p+0x%x]=??", k * 8);
                    }
                    std::fprintf(stderr, "\n");
                } else if (p) {
                    std::fprintf(stderr, "[FATAL]   heap-src   [%s+0x20]=0x%llx -> 不可读\n",
                                 rname[ri], (unsigned long long)p);
                }
            }
        }
    }
    // guard-dispatch 蹦床：槽里不是有效代码指针时，真正目标通常在 rax。
    // 但这个回退会自杀式递归（rax 常常就是调用者本身，实测 0x140d3e654 -> 0x140d6adc8
    // 无限循环到超时），因此默认关闭，只在显式要求时启用。
    static const bool allow_rax_fallback = [] {
        const char* e = std::getenv("MEW_GUARD_RAX_FALLBACK");
        return e && e[0] == '1';
    }();
    if (allow_rax_fallback && ctx && ctx->rax && ctx->rax != target_va) {
        auto it3 = tbl.find(ctx->rax);
        if (it3 != tbl.end()) {
            std::fprintf(stderr, "[shim] guard-dispatch fallback slot=0x%llx -> rax=0x%llx\n",
                         (unsigned long long)target_va, (unsigned long long)ctx->rax);
            it3->second(ctx);
            return;
        }
    }
    record_missing_entry(target_va, cur_fn_va());
    static int miss_logged = 0;
    if (miss_logged++ < 3) call_trace().dump("dispatch miss");
    // 自旋熔断：同一个目标 miss 到上限就不再让它转下去。run 46151590541 实测
    // 0x140bba300 与 0x140be0eb0 各被踩 110 万次（`[FATAL] ... hits=1100000`），
    // 4 号 worker 就是在这一对儿上空转的。默认 200000，`MEW_MISS_SPIN_ABORT=0` 关掉。
    static const uint64_t spin_cap = []() -> uint64_t {
        const char* e = std::getenv("MEW_MISS_SPIN_ABORT");
        if (e && e[0] == '0') return 0;
        return 200000;
    }();
    if (spin_cap && hits == spin_cap) {
        std::fprintf(stderr,
                     "[FATAL] 同一目标 miss 达到上限 %llu（判定为自旋）target=0x%llx in_fn=0x%llx\n",
                     (unsigned long long)spin_cap, (unsigned long long)target_va,
                     (unsigned long long)cur_fn_va());
        std::abort();
    }
    if (mew_unimpl_continue()) {
        // 收集模式必须把这次"调用"当成**已经返回**来收尾：lifter 的 call 形态在调用前
        // 已经 `ctx->rsp -= 8` 并把返回地址压进去了（见 lifter_core.cpp 的
        // `call` 发射：`ctx->rsp -= 8; mem_write(...); dispatch_indirect(..., true)`）。
        // 旧代码这里直接 return，那 8 字节就永久留在栈上 —— **每次 miss 泄漏 8 字节**。
        // run 46151590541 的实测形状：4 号 worker（handle 0x2004 / entry 0x140d4e9cc，
        // SDL/WASAPI 音频初始化）在 0x140bba300、0x140be0eb0 上交替自旋，rsp 从栈底
        // 0x7fb6fce00000 一路跌到 0x7fb6fbfffff8（-14 MB，约 175 万次 push），最后
        // `[CRASH] signal=11 fault=0x7fb6fbfffff8`；日志里 in_fn=0x140c79b00 的
        // 19 条 [SAFE] unmapped write addr=0x7fb6fcdffXXX 全是这个泄漏写出来的假象，
        // 不是新缺陷。补弹之后收集模式仍然继续观察后续路径，但栈不再错位。
        if (ctx) {
            ctx->rax = 0;
            if (is_call) ctx->rsp += 8;
        }
        mew_faked_returns().fetch_add(1, std::memory_order_relaxed);   // v94
        tracer_done(trace_this, target_va, ctx);
        return;
    }
    std::abort();
}

// ---------------- guest 已映射区间登记（垫片防崩） ----------------
struct GuestMemRange { uint64_t lo, hi; };

inline std::vector<GuestMemRange>& guest_mem_ranges() {
    static std::vector<GuestMemRange> r;
    return r;
}

inline void register_guest_range(uint64_t guest_lo, uint64_t len) {
    if (!len) return;
    guest_mem_ranges().push_back({guest_lo, guest_lo + len});
}

// 宿主地址是否真的映射（mincore 不触碰内存内容，只查页表）。
// 用于放行那些由垫片/系统库分配、但没经过我们登记表的合法堆地址。
inline bool host_page_mapped(uint64_t addr, size_t n) {
    static const long page = sysconf(_SC_PAGESIZE);
    if (!page) return false;
    // 溢出护栏（run 46153406360 的崩因）：addr+n-1 是 uint64_t 加法，addr 靠近
    // UINT64_MAX 时会**回绕**。实测 addr=0xffffffffffffffff、n=8 → hi=0，
    // 于是 `for (a=lo; a<=hi; ...)` 一次都不执行、函数直接返回 true，
    // 调用方 memcpy 读 -1 → SIGSEGV fault=0xffffffffffffffff。
    if (!n || addr > UINT64_MAX - (uint64_t)n) return false;
    uint64_t lo = addr & ~(uint64_t)(page - 1);
    uint64_t hi = (addr + n - 1) & ~(uint64_t)(page - 1);
    unsigned char vec = 0;
    for (uint64_t a = lo; a <= hi; a += (uint64_t)page)
        if (mincore(reinterpret_cast<void*>(a), (size_t)page, &vec) != 0) return false;
    return true;
}

inline bool guest_mapped(uint64_t addr, size_t n = 1) {
    if (!addr) return false;
    // 同一个回绕护栏，再补一条「非用户空间」上界：x86-64 用户态地址都在
    // 0x800000000000 以下（我们自己的栈 0x7f..、堆池 0x10000000 都在内），
    // 内核半边一律判未映射，避免任何 -1/-N 类指针走到 memcpy。
    if (addr >= 0x800000000000ULL) return false;
    if (n > 1 && addr > UINT64_MAX - (uint64_t)(n - 1)) return false;
    // O(1)：固定 Guest 堆池 / 镜像 / 栈区 都在这几条区间比较里
    if (g_guest_heap.contains(addr, n)) return true;
    for (const auto& r : guest_mem_ranges())
        if (addr >= r.lo && addr + n <= r.hi) return true;
    // 未登记的地址：交给宿主页表判断。bias=0 时 guest 地址就是宿主地址，
    // 这样 malloc/系统库给的内存不会被 SAFE_MEM 误杀（实测 0x140d6cb90 往堆对象写字段）。
    return host_page_mapped(addr, n);
}

// v76（克劳德的版本，2026-11-30 定稿）：同一 el 第二次进入时打印 prev/now 差异。
// 判据：prev_pos == pos 说明是「同一 shape 内被改」，prev_pos != pos 说明「堆块被复用给了
// 别的 shape」——后者合法，不要误读成改写。固定 256 槽直接映射，不用 std::map，
// 失控期里也不分配内存。限流 40 条。
// v76（[retry]）：在 0x140b73dfd（`cmp rax,rcx`，count_after 刚算完）打 before/after。
// 需要 lifter 在标签发射处插一行 `mew_retry_note(ctx);` 才有数据；没插之前是死代码。
// 两档限流：before != after（真的重试了）40 条，其余（只被调一次）10 条。
inline unsigned long long& mew_retry_rows_a() { static unsigned long long n = 0; return n; }
inline unsigned long long& mew_retry_rows_b() { static unsigned long long n = 0; return n; }
inline void mew_retry_note(X64Ctx* ctx) {
    if (!ctx) return;
    const unsigned long long before = (unsigned long long)(uint32_t)ctx->rbx;
    const unsigned long long after = (unsigned long long)(uint32_t)ctx->rcx;
    const bool dirty = (before != after);
    unsigned long long& n = dirty ? mew_retry_rows_a() : mew_retry_rows_b();
    if (n >= (dirty ? 40ull : 10ull)) return;
    ++n;
    std::fprintf(stderr,
        "[retry] el=0x%llx before=%llu after=%llu %s pos=%d post_stall=%d t=%llums\n",
        (unsigned long long)(ctx->r8 + ctx->rdi), before, after,
        dirty ? "changed" : "stable",
        (int)mew_last_shape_pos, (int)mew_rt_frozen(), mew_now_ms());
}

struct MewElPrev { uint64_t el, beg; uint32_t cnt; int32_t pos; };
inline MewElPrev* mew_el_prev_tab() { static MewElPrev t[256]; return t; }
inline void mew_el_change_note(uint64_t el, uint64_t beg, uint64_t cnt, X64Ctx* ctx) {
    // 两档限流：变化后含 c14==0 的行优先（40 条），其余变化行只留 10 条。
    // 理由：0x140b74320 会被调用方重试，正常收敛也会触发变化，不能让它们吃满限额。
    static unsigned s_rows_zero = 0, s_rows_other = 0;
    MewElPrev& s = mew_el_prev_tab()[(el >> 4) & 255];
    // 触发条件（克劳德定稿）：只要 beg 或 cnt 变了就打，不做过滤。
    // 噪声靠下面两档限流压，不靠丢行——要读的是完整的 prev_cnt→cnt 序列。
    if (s.el == el && (s.beg != beg || s.cnt != (uint32_t)cnt)) {
        // 160 B：8 个十进制 c14 最坏 8×10 位 + 7 个逗号 = 87 字节，留足余量；
        // 读到第 8 条就停，所以 zeros 只代表「前 8 条里有几条空」，不是全量。
        char cbuf[160];
        size_t cp = 0;
        cbuf[0] = 0;
        unsigned zeros = 0;
        const uint64_t lim = (cnt < 8ull) ? cnt : 8ull;
        for (uint64_t i = 0; i < lim && beg; ++i) {
            const unsigned v = (unsigned)mew_ins_read64(ctx, beg + i * 0x20 + 0x14);
            if (v == 0) ++zeros;
            const int w = std::snprintf(cbuf + cp, sizeof(cbuf) - cp, "%s%u",
                                        i ? "," : "", v);
            if (w <= 0) break;
            cp += (size_t)w;
            if (cp + 12 >= sizeof(cbuf)) break;   // 留 12 B 给可能的 "..." 与结尾
        }
        const bool keep = (zeros > 0) ? (s_rows_zero < 40u) : (s_rows_other < 10u);
        if (keep) {
            if (zeros > 0) ++s_rows_zero; else ++s_rows_other;
            std::fprintf(stderr,
                "[el-change] el=0x%llx prev_cnt=%u cnt=%llu prev_beg=0x%llx beg=0x%llx "
                "prev_pos=%d pos=%d zeros=%u c14=[%s]%s rcx=0x%llx post_stall=%d t=%llums\n",
                (unsigned long long)el, s.cnt, (unsigned long long)cnt,
                (unsigned long long)s.beg, (unsigned long long)beg, (int)s.pos,
                (int)mew_last_shape_pos, zeros, cbuf,
                (cnt > lim ? ",..." : ""), (unsigned long long)ctx->rcx,
                (int)mew_rt_frozen(), mew_now_ms());
        }
    }
    s.el = el; s.beg = beg; s.cnt = (uint32_t)cnt; s.pos = mew_last_shape_pos;
}

// v79/tlsvec（纯日志，默认死代码）：TLS 里那个记录向量 {beg,end,cap} 的采样。
// 挂点：头文件的 MEW_SET_CUR_FN(CTX, VA) 宏。**更正**：lifter 只在每个函数入口
// 展开一次（lifter_core.cpp:2285/3702，紧跟 `void sub_<va>(X64Ctx* ctx)` 那一行），
// 不是每条被翻译指令都展开；函数中间的 VA 永远收不到。调用链里依次是
// mew_sitch_note / mew_ins_note / mew_zero_rec_note / mew_parse_note，
// 本函数只是再加一项，按 va 自过滤。**不改 lifter/src/lifter_core.cpp**。
//   va == 0x140b72c40                       → slot[2] 函数入口（依据 lifter_core.cpp:2285/3702）
//     原写 0x140b733e0（函数中间）已改：lifter 只在函数入口发一次 MEW_SET_CUR_FN
//     （lifter_core.cpp:2285/3702），中间地址永远不会成为 VA 实参，那条永远打不出来。
//   va == 0x140b766d0 且 ctx->rcx == 该 vec → 往 TLS vector push 的那次
//                                              （12 个调用点里只有 2 个写这个 vec）
// 限流：每线程最多 10 行；push 与 prologue 各自的前 3 次命中**不论 cnt** 都打
// （hit=1..3），用来区分「挂点没生效」与「cnt 恒为 0」；之后只在 cnt 非 0 时打。
// 事实依据：快路径 0x140b76723 只做 end += 0x20；但 grow 路径的安装函数
// 0x140b76dd1..0x140b76ddb 会把 beg/end/cap 整体重写成
// {arg2, arg2+arg3*0x20, arg2+arg4*0x20}，所以 end 也可被改写，必须看运行期。
inline void mew_tlsvec_note(uint64_t va, X64Ctx* ctx) {
    if (!ctx || !ctx->gs_base) return;
    if (va != 0x140b72c40ull && va != 0x140b766d0ull) return;
    static thread_local unsigned long long s_hit_push = 0, s_hit_pro = 0, s_row = 0;
    if (s_row >= 10ull) return;
    const uint64_t slots = mew_ins_read64(ctx, ctx->gs_base + 0x58);
    if (!slots) return;
    const uint64_t blk = mew_ins_read64(ctx, slots);
    if (!blk) return;
    const uint64_t vec = blk + 0x2D8;
    const bool is_push = (va == 0x140b766d0ull);
    if (is_push && ctx->rcx != vec) return;
    const unsigned long long hit = is_push ? (++s_hit_push) : (++s_hit_pro);
    const uint64_t beg = mew_ins_read64(ctx, vec);
    const uint64_t end = mew_ins_read64(ctx, vec + 8);
    const uint64_t cap = mew_ins_read64(ctx, vec + 0x10);
    const unsigned long long cnt =
        (end > beg) ? (unsigned long long)((end - beg) >> 5) : 0ull;
    if (hit > 3ull && !cnt) return;            // 前 3 次命中不受 cnt 限制
    ++s_row;
    std::fprintf(stderr,
        "[tlsvec] %s hit=%llu tid=0x%llx beg=0x%llx end=0x%llx cap=0x%llx cnt=%llu "
        "rsp=0x%llx pos=%d post_stall=%d t=%llums\n",
        is_push ? "push" : "pro", hit,
        (unsigned long long)(uintptr_t)&s_hit_push,
        (unsigned long long)beg, (unsigned long long)end,
        (unsigned long long)cap, cnt,
        (unsigned long long)ctx->rsp, (int)mew_last_shape_pos,
        (int)mew_rt_frozen(), mew_now_ms());
}

// 函数/垫片入口处的返回地址（= guest 栈顶）。用来在调用环里定位"是谁调的这一层"。
// v74：空点记录探针（纯日志，不改行为）。来由：0x140b74320 冷块里
// needed=(c14-1)+r8d；c14=0、r8d=0 时是 0xFFFFFFFFFFFFFFFF，0x140b746e3 的
// test r14d,r14d 只看低 32 位（=0xFFFFFFFF）所以放行，于是 0x140b74701 的
// shl rdx,3 申请 0x7FFFFFFF8=34,359,738,360。这里只在入口扫元素内 0x20 字节
// 记录向量，报 c14==0 的条目与调用环尾部，不动任何寄存器/返回值。
inline void mew_zero_rec_note(uint64_t va, X64Ctx* ctx) {
    if (va != 0x140b74320ull || !ctx || !ctx->rdx) return;
    static unsigned long long s_calls = 0, s_shown = 0, s_zero_total = 0;
    const uint64_t el = ctx->rdx;
    const uint64_t beg = mew_ins_read64(ctx, el + 0x18);
    const uint64_t end = mew_ins_read64(ctx, el + 0x20);
    const uint64_t n = (end > beg) ? ((end - beg) >> 5) : 0ull;
    // v76：同一 el 第二次进入时记差异（克劳德版，函数定义在 [zero-rec] 之前）。
    mew_el_change_note(el, beg, n, ctx);
    if (!beg || end <= beg) return;
    if (n == 0 || n > 4096) return;
    ++s_calls;
    unsigned long long nz = 0;
    uint64_t zi[32];
    size_t zn = 0;
    for (uint64_t i = 0; i < n; ++i) {
        if ((uint32_t)mew_ins_read64(ctx, beg + i * 0x20 + 0x14) != 0) continue;
        ++nz;
        ++s_zero_total;
        if (zn < 32) zi[zn++] = i;
    }
    if (!nz) return;
    if (s_shown < 40 || (s_calls % 500ull) == 0) {
        ++s_shown;
        char zbuf[256];
        size_t zp = 0;
        zbuf[0] = 0;
        for (size_t k = 0; k < zn; ++k) {
            const int w = std::snprintf(zbuf + zp, sizeof(zbuf) - zp, "%s%llu",
                                        k ? "," : "", (unsigned long long)zi[k]);
            if (w <= 0) break;
            zp += (size_t)w;
            if (zp + 8 >= sizeof(zbuf)) break;
        }
        std::fprintf(stderr,
            "[zero-rec] shape=%llu call=%llu el=0x%llx n=%llu zeros=%llu [%s]%s "
            "rcx=0x%llx rsp=0x%llx total=%llu pos=%d bitpos=%u buf=0x%llx alloc=%llu t=%llums "
            "post_stall=%d\n",
            (unsigned long long)mew_shape_seq(), s_calls, (unsigned long long)el,
            (unsigned long long)n, nz, zbuf, (nz > zn ? ",..." : ""),
            (unsigned long long)ctx->rcx, (unsigned long long)ctx->rsp, s_zero_total,
            (int)mew_last_shape_pos, mew_last_shape_bitpos,
            mew_last_shape_buf, mew_last_shape_alloc, mew_now_ms(),
            (int)mew_rt_frozen());
        call_trace().dump_tail(32);
        std::fflush(stderr);
    }
}

inline uint64_t mew_guest_ret(X64Ctx* ctx) {
    if (!ctx) return 0;
    if (ctx->rsp <= 0x10000ULL || ctx->rsp >= 0x7fffffff0000ULL) return 0;
    if (!guest_mapped(ctx->rsp, 8)) return 0;
    uint64_t ret = 0;
    std::memcpy(&ret, reinterpret_cast<const void*>((uintptr_t)(ctx->rsp + ctx->mem_bias)), sizeof(ret));
    return ret;
}

// v76（纯日志）：0x140b72c40 每次进入时的调用者返回地址。
// 判据：空记录若都来自同一个 ret，说明是同一层调用反复产出；
//       若 ret 分散，说明上层有多条路径在构造 shape 元素。
inline unsigned long long mew_parse_n = 0;
inline void mew_parse_note(uint64_t va, X64Ctx* ctx) {
    if (va != 0x140b72c40ull || !ctx) return;
    const unsigned long long k = ++mew_parse_n;
    if (!(k <= 40ull || (k % 500ull) == 0)) return;
    std::fprintf(stderr, "[parse] n=%llu ret=0x%llx rcx=0x%llx rdx=0x%llx rsp=0x%llx t=%llu\n",
                 (unsigned long long)k, (unsigned long long)mew_guest_ret(ctx),
                 (unsigned long long)ctx->rcx, (unsigned long long)ctx->rdx,
                 (unsigned long long)ctx->rsp, (unsigned long long)mew_now_ms());
    std::fflush(stderr);
}

// MEW_WATCH=0xaddr[,0xaddr...]：对指定地址的读写打点（定位"谁把它清零了"）。
inline std::vector<uint64_t>& mew_watch_addrs() {
    static std::vector<uint64_t> v = [] {
        std::vector<uint64_t> out;
        const char* e = std::getenv("MEW_WATCH");
        if (e) {
            std::string s(e);
            size_t p = 0;
            while (p <= s.size()) {
                size_t q = s.find(',', p);
                std::string tok = s.substr(p, q == std::string::npos ? std::string::npos : q - p);
                if (!tok.empty()) out.push_back(std::strtoull(tok.c_str(), nullptr, 0));
                if (q == std::string::npos) break;
                p = q + 1;
            }
        }
        return out;
    }();
    return v;
}
inline bool mew_watch_on() {
    static const bool on = !mew_watch_addrs().empty();
    return on;
}
// v27：通用 NULL 自旋计数。[SAFE] 的打印有「每类型 20 条」上限，打满之后完全看不出
// 它还在不在转；这里按 (in_fn, addr) 记数，每 20 万次打一行，站点最多 8 个。
// 无锁：只用于定位，撕裂值不影响判读。
inline void mew_spin_hit(uint64_t fn, uint64_t addr) {
    struct Site { uint64_t fn; uint64_t addr; unsigned long long n; };
    static Site sites[8] = {};
    for (int i = 0; i < 8; ++i) {
        if (sites[i].fn == fn && sites[i].addr == addr) {
            unsigned long long n = ++sites[i].n;
            if ((n % 200000ull) == 0)
                std::fprintf(stderr, "[spin] in_fn=0x%llx addr=0x%llx hits=%llu\n",
                             (unsigned long long)fn, (unsigned long long)addr, n);
            return;
        }
    }
    for (int i = 0; i < 8; ++i) {
        if (sites[i].fn == 0) {
            sites[i].fn = fn; sites[i].addr = addr; sites[i].n = 1;
            std::fprintf(stderr, "[spin] new-site in_fn=0x%llx addr=0x%llx\n",
                         (unsigned long long)fn, (unsigned long long)addr);
            return;
        }
    }
}
// v26：把线程栈上「像返回地址」的 qword 打出来，用来在没有 unwind 表的情况下
// 手工还原调用链。rsp 是该线程自己的宿主栈，往高地址读 0x180 字节仍在它 1MB
// 栈内（栈向下长，rsp..rsp+N 反而更靠近栈顶），所以这一步不会越界。
// 只保留落在镜像 [0x140000000,0x141400000) 里的值，日志才不至于爆。
inline void mew_stack_scan(const char* tag, uint64_t rsp, int nq) {
    if (!rsp || rsp < 0x10000) return;
    std::fprintf(stderr, "[stack] %s rsp=0x%llx:", tag, (unsigned long long)rsp);
    const uint64_t* p = (const uint64_t*)(uintptr_t)(rsp & ~7ull);
    int shown = 0;
    for (int i = 0; i < nq; ++i) {
        uint64_t v = 0;
        std::memcpy(&v, p + i, sizeof(v));
        if (v >= 0x140000000ull && v < 0x141400000ull) {
            std::fprintf(stderr, " +%02x:%llx", i * 8, (unsigned long long)v);
            if (++shown >= 24) break;
        }
    }
    std::fprintf(stderr, "\n");
}
inline uint64_t mew_bits(const void* p, size_t n) {
    uint64_t b = 0;
    if (n > 8) n = 8;
    std::memcpy(&b, p, n);
    return b;
}
inline bool mew_watch_hit(uint64_t addr, size_t n) {
    if (!mew_watch_on()) return false;
    for (uint64_t w : mew_watch_addrs())
        if (addr <= w && w < addr + n) return true;
    return false;
}

// 位读取器探针（纯诊断，不改变行为）：
// 0x140a54230 = read_bits(BitStream* s, n)，机器码已手工解过 —— pos 只增不减
// （pos += (n+bitpos)>>3）、取 *(u32*)(s->buffer + pos)、**没有任何边界比较也没有
// refill 路径**。数据用完之后它会一路向高地址读映射内的垃圾，产生的记录 kind
// 永远不为 0，于是 loopA(0x140b70650) 的 do{...}while(vec.back().byte[1] != 0)
// 永不退出，读侧（gpak 顺序读）就再也拿不到请求。
// 这里每 20 万次打一行，量出「读地址相对 buffer 起点的偏移」和「buffer 那个
// 分配的真实尺寸」，越界多少一目了然，再决定把界卡在哪。
inline bool mew_bitcap_family(uint64_t va) {
    return va == 0x140a54230ull || va == 0x140a54340ull ||
           va == 0x140b6e230ull || va == 0x140a58b30ull;
}
inline bool mew_bitstream_fields(uint64_t va, int* poff, int* boff) {
    if (va == 0x140a58b30ull) { *poff = 0x10; *boff = 0x18; return true; }
    if (mew_bitcap_family(va)) { *poff = 0x08; *boff = 0x10; return true; }
    return false;
}
struct MewBitStreamSlots { uint64_t rdi_; uint64_t rsi_; uint64_t rbx_; uint64_t rcx_; };
inline MewBitStreamSlots& mew_bitstream_slots() {
    static thread_local MewBitStreamSlots v{0, 0, 0, 0};
    return v;
}
inline uint64_t mew_bitstream_cand(int i) {
    const MewBitStreamSlots& s = mew_bitstream_slots();
    return i == 0 ? s.rdi_ : (i == 1 ? s.rsi_ : (i == 2 ? s.rbx_ : s.rcx_));
}

inline bool mew_bitprobe_on() {
    static int cached = -1;
    if (cached < 0) {
        const char* v = std::getenv("MEW_BITPROBE");
        cached = (v && v[0] == '0') ? 0 : 1;   // 默认开；MEW_BITPROBE=0 关
    }
    return cached == 1;
}

inline void mew_bitprobe_read(X64Ctx* ctx, uint64_t addr, size_t n) {
    static unsigned long long hits = 0;
    ++hits;
    if (hits != 1 && (hits % 200000ull) != 0) return;
    int _poff = 0, _boff = 0;
    if (!mew_bitstream_fields(cur_fn_va(), &_poff, &_boff)) return;
    uint64_t s = 0;
    for (int _i = 0; _i < 4 && !s; ++_i) {   // 4 = rdi/rsi/rbx/rcx
        const uint64_t _c = mew_bitstream_cand(_i);
        if (!_c || !guest_mapped(_c, 0x20)) continue;
        int32_t _pos = 0; uint64_t _buf = 0;
        std::memcpy(&_pos, reinterpret_cast<const void*>((uintptr_t)(_c + _poff)), sizeof(_pos));
        std::memcpy(&_buf, reinterpret_cast<const void*>((uintptr_t)(_c + _boff)), sizeof(_buf));
        if (_buf && _pos >= 0 && addr == _buf + (uint64_t)(int64_t)_pos) s = _c;
    }
    if (!s) return;
    if (!guest_mapped(s, 0x18)) {
        std::fprintf(stderr, "[bitprobe] n=%llu addr=0x%llx s=0x%llx (s unmapped)\n",
                     hits, (unsigned long long)addr, (unsigned long long)s);
        return;
    }
    int32_t pos = 0; unsigned bitpos = 0; uint64_t buf = 0;
    std::memcpy(&pos, reinterpret_cast<const void*>((uintptr_t)(s + 8)), sizeof(pos));
    std::memcpy(&bitpos, reinterpret_cast<const void*>((uintptr_t)(s + 0xc)), 1);
    std::memcpy(&buf, reinterpret_cast<const void*>((uintptr_t)(s + 0x10)), sizeof(buf));
    size_t asz = 0;
    const bool have = (buf != 0) && g_guest_heap.block_size_of(buf, asz);
    const long long off = (buf != 0) ? (long long)(addr - buf) : -1;
    const long long over = (have && asz) ? ((long long)(addr - buf) + (long long)n) - (long long)asz : -1;
    std::fprintf(stderr,
                 "[bitprobe] n=%llu addr=0x%llx off=%lld pos=%d bitpos=%u buf=0x%llx "
                 "alloc=%zu over=%lld rsp=0x%llx\n",
                 hits, (unsigned long long)addr, off, (int)pos, bitpos,
                 (unsigned long long)buf, asz, over,
                 (unsigned long long)ctx->rsp);
}

// v107：把这次位流读塞进 ring。候选对象识别与 mew_bitprobe_read 同法（buf+pos==addr），
// 但**不做任何拦截**；casz 查不到就记 0、over 记 -1，判读时按「未知」处理。
inline void mew_bs_ring_probe(X64Ctx* ctx, uint64_t addr, size_t n) {
    const uint64_t cfn = cur_fn_va();
    int poff = 0, boff = 0;
    if (!mew_bitstream_fields(cfn, &poff, &boff)) return;
    uint64_t s = 0, buf = 0;
    int32_t pos = 0;
    for (int i = 0; i < 4 && !s; ++i) {
        const uint64_t c = mew_bitstream_cand(i);
        if (!c || !guest_mapped(c, 0x20)) continue;
        int32_t p = 0; uint64_t b = 0;
        std::memcpy(&p, reinterpret_cast<const void*>((uintptr_t)(c + (uint64_t)poff)), sizeof(p));
        std::memcpy(&b, reinterpret_cast<const void*>((uintptr_t)(c + (uint64_t)boff)), sizeof(b));
        if (b && p >= 0 && addr == b + (uint64_t)(int64_t)p) { s = c; buf = b; pos = p; }
    }
    if (!s) return;                       // 归属不明的不进 ring，避免噪声淹没关键条目
    size_t casz = 0;
    const bool have = (buf != 0) && g_guest_heap.block_size_of(buf, casz);
    const int64_t over = have ? (int64_t)((addr - buf) + (uint64_t)n) - (int64_t)casz : -1;
    // 小炸鱼第 1 点：把读出来的原始字节一起留下。over<=0 时就是靠它判断
    // 「字节本来就坏」还是「字节是对的、变长整数解码算错」。
    uint64_t val = 0;
    if (guest_mapped(addr, 8)) {
        std::memcpy(&val, reinterpret_cast<const void*>((uintptr_t)addr), sizeof(val));
    } else if (guest_mapped(addr, 4)) {
        uint32_t v4 = 0;
        std::memcpy(&v4, reinterpret_cast<const void*>((uintptr_t)addr), sizeof(v4));
        val = v4;
    }
    mew_bs_ring_push(cfn, s, buf, addr, (uint64_t)n, (int64_t)pos,
                     have ? (uint64_t)casz : 0ull, over, val);
}

// 越界收敛（默认开，MEW_BITCAP=0 关）：读地址一旦越过「位流缓冲区所属分配」的
// 尾巴，就按「流已结束」返回 0。零位流 → 记录 kind==0 → loopA 的 while 退出。
// 越过分配边界读在 C/C++ 里本来就是 UB，所以这条不会切掉合法数据；buffer 不是
// 分配起点（找不到尺寸）时守卫自动失效，宁可不收敛也不误伤。
// ===== v113：0x140a58b30 的无边界 strlen 收口（窄守卫，只此一个函数）=====
// v111 实测把这个 bug 变成确定性复现：faked_returns 从 3,643,907 掉到 1 之后，
// 引擎走到 0x140a58b30，链为
//   mov rax,-1 ; inc rax ; cmp byte [rcx+rax],0 ; jne      (rcx = buf+pos)
// 它把压缩块一路扫到读到的边界，长度喂给 std::string → map emplace →
// count=(int)(len/max_load_factor) → cvttss2si 给 0x80000000 → 桶数越 2^59 →
// length_error("invalid hash bucket count") → ExitProcess(3)。
// 越界读在 C/C++ 里本来就是 UB：在块尾/超限处让 strlen 读到 0，长度变成
// 「块内剩余字节数」，解析继续而不是整进程退出。
inline uint64_t mew_strbound_cap() {
    static uint64_t v = [] {
        const char* e = std::getenv("MEW_STRBOUND_CAP");
        if (e && e[0]) return (uint64_t)std::strtoull(e, nullptr, 0);
        return (uint64_t)65536;
    }();
    return v;
}
inline bool mew_strbound_on() {
    static int cached = -1;
    if (cached < 0) {
        const char* v = std::getenv("MEW_STRBOUND");
        cached = (v && v[0] == '0') ? 0 : 1;
    }
    return cached == 1;
}

inline bool mew_bitcap_on() {
    static int cached = -1;
    if (cached < 0) {
        const char* v = std::getenv("MEW_BITCAP");
        cached = (v && v[0] == '0') ? 0 : 1;   // 默认开
    }
    return cached == 1;
}

inline uint64_t mew_bitstream_live(int i, X64Ctx* ctx) {
    if (!ctx) return 0;
    const X64Ctx& c = *ctx;
    return i == 0 ? c.rdi : (i == 1 ? c.rsi : (i == 2 ? c.rbx : c.rcx));
}
// v58 新增（纯诊断，不改行为）：per-fn 命中分解。v50 实测 fired=5226，但打印条件
// 是 `k<=20 || k%20000==0`，5,226 < 20,000，所以 k=21..5226 这 5,206 次一条日志都没有；
// 前 20 条全是 0x140a54340（误伤形态：[SAFE] addr=0x8 与它一一对应）。真正消掉
// length_error 的函数就藏在这 5,206 次里，这里是把它按 fn 记账并单独打印。
inline unsigned long long mew_now_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000ull + (unsigned long long)(ts.tv_nsec / 1000000);
}

struct MewBitcapFnTally { uint64_t va = 0; unsigned long long n = 0; };
struct MewBitcapDiag {
    unsigned long long fam = 0, novalid = 0, nocasz = 0, beyond = 0, notseq = 0, fired = 0;
    // v103B 三桶：ok = 同一条流的正常读（放行）；hit = 归属确认且确实越界（开火）；
    // bad = 归属不明（放行，只记账）。归属与越界是 AND，不是替换。
    unsigned long long ok = 0, hit = 0, bad = 0;
    // v103B 实测：bad 里 20 条全是「函数自身的栈/全局读」（addr 落在 guest 栈 0x7efe… 和
    // .data 0x1411…，off 分别 1.4e14 / 4.9e9），根本不可能是 [buf+pos]。
    // 它们永远不满足 owned，于是把 bad 淹掉。所以只把「落在 buf 附近窗口内」的算 bad，
    // 其余单记 bad_other，不再打印。
    unsigned long long bad_other = 0;
    // v103B：hit 按越界距离拆两档。over = off + n - casz。
    //   hit_tail: over <= 15  → 跨块尾但落在相邻块内的 SIMD/多字节尾部读，真机合法
    //   hit_far : over >  15  → 真的很远，才是该拦的
    unsigned long long hit_tail = 0, hit_far = 0;
    // v103B：缓存重查失败计数。block_size_of 返回 false 有两种情形（buf 已释放未复用 /
    // buf 从不是分配起点）。此时**保留旧 casz**、只记数，绝不把 casz 归 0。
    unsigned long long casmiss = 0;
    MewBitcapFnTally fn[8];
    int nslots = 0;
    unsigned long long nspill = 0;   // 超过 8 个不同 fn 之后的总量
};
inline MewBitcapDiag& mew_bitcap_diag() { static MewBitcapDiag d; return d; }
inline void mew_bitcap_note_fn(uint64_t va) {
    MewBitcapDiag& d = mew_bitcap_diag();
    for (int i = 0; i < d.nslots; ++i)
        if (d.fn[i].va == va) { ++d.fn[i].n; return; }
    if (d.nslots < 8) { d.fn[d.nslots].va = va; d.fn[d.nslots].n = 1; ++d.nslots; return; }
    ++d.nspill;
}
inline void mew_bitcap_diag_tick() {
    MewBitcapDiag& d = mew_bitcap_diag();
    ++d.fam;
    // v103B 实测：整轮 fam 只到 ~3.5M（319 秒 × 约 1.1 万次/秒），而阈值是 4,000,000，
    // 于是 [bitcap-diag] 一行都没打出来 —— 三桶和 fam/ok 全成了盲区。
    // 改成前 4 次每次打，之后每 20 万次打一行。
    if (d.fam > 4 && (d.fam % 200000ull)) return;
    std::fprintf(stderr,
                 "[bitcap-diag] fam=%llu novalid=%llu nocasz=%llu beyond=%llu notseq=%llu fired=%llu ok=%llu hit=%llu hit_tail=%llu hit_far=%llu bad=%llu bad_other=%llu casmiss=%llu\n",
                 d.fam, d.novalid, d.nocasz, d.beyond, d.notseq, d.fired, d.ok, d.hit, d.hit_tail, d.hit_far, d.bad, d.bad_other, d.casmiss);
    for (int i = 0; i < d.nslots; ++i)
        std::fprintf(stderr, "[bitcap-diag-fn] fn=0x%llx fired=%llu\n",
                     (unsigned long long)d.fn[i].va, d.fn[i].n);
    if (d.nspill)
        std::fprintf(stderr, "[bitcap-diag-fn] spill=%llu\n", d.nspill);
}

// v58 心跳（纯诊断，MEW_FAMHB=0 关）：每 10 万次位流族读打一行。
// 目的：`[rt-stall]` 只说明「gpak 文件读停了」，不说明解析线程是否还在跑。若停摆之后
// 仍持续出现 [fam] 行，说明解析线程在缓冲区里自转（循环不退出）；若 [fam] 也一起断，
// 说明线程阻塞在锁/分配上，方向完全不同。行里带 buffer+pos 的 24 字节，就是记录流本身。
inline void mew_fam_heartbeat(X64Ctx* ctx) {
    static int on = -1;
    if (on < 0) {
        const char* v = std::getenv("MEW_FAMHB");
        on = (v && v[0] == '0') ? 0 : 1;   // 默认开
    }
    if (!on) return;
    MewBitcapDiag& d = mew_bitcap_diag();
    if (d.fam % 100000ull) return;
    (void)ctx;
    const uint64_t fn = cur_fn_va();
    int poff = 0, boff = 0;
    uint64_t s = 0;
    if (mew_bitstream_fields(fn, &poff, &boff)) {
        for (int i = 0; i < 4 && !s; ++i) {
            const uint64_t c = mew_bitstream_cand(i);
            if (!c || !guest_mapped(c, 0x20)) continue;
            int32_t p = 0; uint64_t b = 0;
            std::memcpy(&p, (const void*)((uintptr_t)(c + (uint64_t)poff)), sizeof(p));
            std::memcpy(&b, (const void*)((uintptr_t)(c + (uint64_t)boff)), sizeof(b));
            if (b && p >= 0) s = c;   // 心跳放宽：不要求 addr == buf + pos
        }
    }
    int32_t pos = -1; unsigned bitpos = 0; uint64_t buf = 0;
    if (s) {
        std::memcpy(&pos, (const void*)((uintptr_t)(s + (uint64_t)poff)), sizeof(pos));
        if (poff == 0x08) std::memcpy(&bitpos, (const void*)((uintptr_t)(s + 0xc)), 1);
        std::memcpy(&buf, (const void*)((uintptr_t)(s + (uint64_t)boff)), sizeof(buf));
    }
    char hex[3 * 24 + 8];
    hex[0] = 0;
    if (buf && pos >= 0 && guest_mapped(buf + (uint64_t)pos, 24)) {
        const unsigned char* p8 = reinterpret_cast<const unsigned char*>((uintptr_t)(buf + (uint64_t)pos));
        int hi = 0;
        for (int i = 0; i < 24; ++i) {
            std::snprintf(hex + hi, 4, "%02x", p8[i]);
            hi += 2;
            if ((i & 7) == 7 && i != 23) hex[hi++] = '.';
        }
        hex[hi] = 0;
    }
    size_t asz = 0;
    const bool have = buf && g_guest_heap.block_size_of(buf, asz);
    std::fprintf(stderr,
                 "[fam] n=%llu t=%llums fn=0x%llx s=0x%llx pos=%d bitpos=%u buf=0x%llx alloc=%zu "
                 "beyond=%llu fired=%llu b24=%s\n",
                 d.fam, mew_now_ms(), (unsigned long long)fn, (unsigned long long)s,
                 (int)pos, bitpos, (unsigned long long)buf, have ? asz : (size_t)0,
                 d.beyond, d.fired, hex);
}

// v103B：候选从「8 选 1」改成「本次调用的 this」，并在原开火条件上 AND 一个「归属」判据。
// 依据（静态）：0x140a54340 体内对 rdi 的写入只有入口 `mov rdi,rcx` 与两处收尾 `pop rdi`，
// 且 rdi 是 callee-saved，穿过 0x140b6e230 -> 0x140a54230 两层返回后仍等于外层 this。
//
// 判据是两条 AND，缺一不可：
//   owned = (off == pos) || (off == pos - 1)   // 归属：这次读确实落在本条流的游标上
//                                              // （pos-1 是 pos 提前写回的晚一拍）
//   oob   = (off + n > casz)                   // 越界：确实越过这块分配
//   owned && oob  -> 开火归零（真越界）
//   owned && !oob -> 正常读，放行，计 ok
//   !owned        -> 归属不明，放行，计 bad（v100 那 20 条会全部落到这里，且不再归零）
//
// 为什么必须 AND 而不是替换：`off == pos` 在正常读上恒成立，单独拿它当开火条件会把
// 每一条正常读都归零；反过来只看 oob 又会把邻居对象的字段当成本流越界（v100 的误伤）。
// v103B 定位（2026-11-30 17:33Z）：**探针版，只观测、不归零**。
// 归零这个动作已经被 v100 那 20 条误伤证明有害；本版先把它关掉，只做归属/越界判定与计数。
// 想恢复归零只需把 kMewBitcapZero 改成 true（判定逻辑不变）。
static constexpr bool kMewBitcapZero = false;

inline bool mew_bitcap_overflow(X64Ctx* ctx, uint64_t addr, size_t n) {
    const uint64_t cfn = cur_fn_va();
    if (cfn != 0x140a54340ull) return false;   // 本版只覆盖这一个读者，其余族成员放行
    if (!ctx) return false;
    const int poff = 0x08, boff = 0x10;        // 该函数固定 pos@+0x08 / buf@+0x10
    MewBitcapDiag& dg = mew_bitcap_diag();
    const uint64_t s = ctx->rdi;               // live rdi 全程 = this
    if (!s || !guest_mapped(s, 0x20)) { ++dg.novalid; return false; }
    if (addr >= s && addr < s + 0x20) return false;   // 对象自身头部，不是流数据
    int32_t pos = 0;
    uint64_t buf = 0;
    std::memcpy(&pos, (const void*)(s + poff), sizeof(pos));
    std::memcpy(&buf, (const void*)(s + boff), sizeof(buf));
    if (!buf || pos < 0) { ++dg.novalid; return false; }
    if (addr < buf) return false;
    const long long off = (long long)(addr - buf);
    const bool owned = (off == (long long)pos) || (off == (long long)pos - 1);
    if (!owned) {                              // 归属不明 -> 放行，绝不归零
        // 只把「离 buf 不远」的算 bad：栈/全局读（off 动辄 4.9e9、1.4e14）是函数自己的
        // 溢出槽与全局访问，跟这条流无关，单记 bad_other，避免把三桶判据淹掉。
        const long long win_off = (long long)(addr - buf);
        if (win_off < 0 || win_off > (long long)(4ll << 20)) { ++dg.bad_other; return false; }
        const unsigned long long nb = ++dg.bad;
        if (nb <= 20)
            std::fprintf(stderr,
                         "[bitcap] bad#%llu fn=0x%llx s=0x%llx addr=0x%llx off=%lld pos=%d "
                         "size=%zu (放行)\n",
                         nb, (unsigned long long)cfn, (unsigned long long)s,
                         (unsigned long long)addr, off, (int)pos, n);
        return false;
    }
    // casz 缓存：只按地址缓存会有一个失效风险——块释放后同地址被重新分配成不同大小的块时，
    // 缓存不知情，hit_far 的判定就会拿过期 casz 当证据（探针版不归零，不会伤引擎，但会污染判读）。
    // 缓解：同一 buf 上每 1024 次读强制重查一次 block_size_of，把过期窗口压到 1024 读以内。
    thread_local uint64_t cbuf = 0;
    thread_local size_t casz = 0;
    thread_local unsigned long long chits = 0;
    if (buf != cbuf) {
        size_t z = 0;
        cbuf = buf;
        chits = 0;
        if (g_guest_heap.block_size_of(buf, z)) { casz = z; }
        else { casz = 0; ++dg.casmiss; }        // 首次就查不到：casz 保持 0，下面走 nocasz，不下越界结论
    } else if ((++chits & 1023ull) == 0) {
        size_t z = 0;
        // 重查失败时**保留旧 casz**（buf 可能刚被释放、地址尚未复用）；归 0 会让这条流上
        // 所有 owned 读失去"越界可判定"能力，白白丢掉检测，所以只记 casmiss。
        if (g_guest_heap.block_size_of(buf, z)) { casz = z; } else { ++dg.casmiss; }
    }
    if (casz == 0) {
        const unsigned long long nc = ++dg.nocasz;
        // 打前 8 条样本 + 每 5 万条一条：用于区分三种 nocasz 成因
        //   ① buf 已释放（地址还没被复用）② buf 从来不是分配起点
        //   ③ buf = 分配起点 + 偏移（buffer 指向某结构体内部数据区）——这种会让 nocasz 从一开始就很大
        if (nc <= 8 || (nc % 50000ull) == 0)
            std::fprintf(stderr,
                         "[bitcap] nocasz#%llu fn=0x%llx s=0x%llx buf=0x%llx pos=%d addr=0x%llx "
                         "off=%lld size=%zu\n",
                         nc, (unsigned long long)cfn, (unsigned long long)s,
                         (unsigned long long)buf, (int)pos, (unsigned long long)addr, off, n);
        if (nc <= 8) {
            // 只在前 8 条上做一次回溯扫描：如果 buf 其实是「分配起点 + 偏移」，
            // 那么存在 d>0 使 block_size_of(buf-d) 命中且 buf-d+size > buf。
            // 这样能把「已释放」「不是分配起点」「起点+偏移」三种成因一次分开。
            for (unsigned long long dd = 1; dd <= 8192ull; ++dd) {
                size_t zz = 0;
                if (g_guest_heap.block_size_of(buf - dd, zz) && (buf - dd) + zz > buf) {
                    std::fprintf(stderr,
                                 "[bitcap] nocasz-scan#%llu buf=0x%llx base=0x%llx dist=%llu alloc=%zu "
                                 "left=%lld (buf 在块内偏移)\n",
                                 nc, (unsigned long long)buf, (unsigned long long)(buf - dd),
                                 dd, zz, (long long)((buf - dd) + zz) - (long long)buf);
                    break;
                }
            }
        }
        return false;
    }
    if (off + (long long)n <= (long long)casz) { ++dg.ok; return false; }   // 同一条流的正常读
    ++dg.hit;
    ++dg.beyond;
    const long long over = off + (long long)n - (long long)casz;
    if (over <= 15) ++dg.hit_tail; else ++dg.hit_far;
    static unsigned long long ncap = 0;
    static int blown = 0;
    if (blown) return false;
    ++ncap;
    const unsigned long long k = ncap;
    if (!(k <= 200000ull)) {
        blown = 1;
        std::fprintf(stderr, "[bitcap] breaker: too many hits, guard off for this run\n");
        return false;
    }
    ++dg.fired;
    mew_bitcap_note_fn(cfn);
    if (k <= 20 || (k % 20000ull) == 0)
        std::fprintf(stderr,
                     "[bitcap] n=%llu fn=0x%llx s=0x%llx addr=0x%llx pos=%d size=%zu alloc=%zu "
                     "off=%lld over=%lld bucket=%s ret0\n",
                     k, (unsigned long long)cfn, (unsigned long long)s,
                     (unsigned long long)addr, (int)pos, n, casz, off, over,
                     over <= 15 ? "hit_tail" : "hit_far");
    return kMewBitcapZero;   // 探针版：一律放行，真实读照常完成
}

// v61：shape 记录循环计量（纯诊断，不改变任何返回值）。
// 背景：v58 的 [fam] b24 里出现 `40 00`（SWF ShowFrame 标签头）与 fff8fffc（5-bit -1 的
// shape 边），说明 loopA(0x140b70650) 在解析 shape 时读到了 payload 之外。要在日志里
// 直接看见「某个 shape 解码了多少条记录」，就必须同时数：
//   0x140b70650 入口 = 一个 shape 开始（rcx=输出 vector, rdx=holder, [rdx]=BitStream*）
//   0x140b6f980 入口 = 解码一条记录（rcx=记录, rdx=holder）
// 判据：相邻两条 [shape] 之间 dec 的增量就是这个 shape 的记录数。正常 shape 是几十到几千；
// 若出现百万级增量，就是那个 shape 越界自转，再用 pos 窗口把它和 payload 边界对上。
// ===== v123：疑似 map 头守卫（补 mem_write 之外的直写路径）=====
// 为什么另开一条通道：v121 的 [glyph] 在**入口**就把 _Mysize 读成
//   0x0000010100000000（lo32=0、hi32=0x101=257）
// 这个形状不像算术结果，更像两个文件字节 01 01 落进了高半。而下面两条路径
// 全都不走 mem_write，值陷阱一行都不会打：
//   * ReadFile  = std::fread 直写 guest 内存（shims/win32_kernel32.cpp:948）
//   * HeapReAlloc = std::memcpy/memset 直写（同文件 623/627）
// 所以这里改成按地址抓：
//   1) 见到 4 字节写 0x3F800000（unordered_map 的 _Max_load_factor=1.0f 落在
//      map+0x00）就把该地址记为疑似 map 头，最多 32 个，并当场抄一次 +0x00..+0x40；
//   2) 之后任何写只要碰到 [A, A+0x40)，就复检 A+0x10 的 qword：>= 2^32 判坏，
//      打一行带来源/in_fn/ret；
//   3) 该字段最近 8 次写入留成环，判坏时一起倒出当"健康基线"（正常应是 1,2,3...）。
// 判据：
//   BAD src=store      → mem_write 抓到的，in_fn/ret 直接定位写者；
//   BAD src=ReadFile   → fread 越界直写，查 want 与目标块容量；
//   BAD via=shape      → 写发生在两条通道之外，去补别的直写 API;
//   全程安静           → 覆盖点没碰到 [A, A+0x40)（指向别的对象），转构造缺失分支。
// v124：可选语义修复。默认关；MEW_MAPFIX=1 时在字形表入口把 _Mysize 改回
// **链表真实节点数**。这不是"把坏值抹平"：map 在 v121/v122 两轮都走到 0 个节点，
// 所以正确值就是 0，改回去是恢复不变量。目的不是"修好"，而是让解析越过 n=2900，
// 看解析完成之后引擎到底做什么（帧循环是否起来、glTexImage2D 是否 >1）。
// 开启时必须同时看 [mapfix] 行确认它确实改过，且解析是否仍会在别处崩。
inline bool mew_mapfix() {
    static const bool v = []() {
        const char* s = std::getenv("MEW_MAPFIX");
        return s && s[0] == '1';
    }();
    return v;
}

inline constexpr int MEW_MAPHDR_MAX = 32;
struct MewMapHdrRec { uint64_t val, in_fn, ret, t; };
struct MewMapHdrSlot {
    std::atomic<uint64_t> base{0};
    std::atomic<int> bad{0};
    std::atomic<unsigned> rn{0};
    std::atomic<uint64_t> base_val{0};   // 武装那一刻 +0x10 的值
    unsigned char snap[0x40];            // 武装那一刻的 map 头快照
    MewMapHdrRec ring[16];
};
inline MewMapHdrSlot g_mew_maphdr[MEW_MAPHDR_MAX];
inline std::atomic<int> g_mew_maphdr_n{0};

inline void mew_maphdr_snap(int i, const char* why, uint64_t wlo, uint64_t whi,
                            const char* src) {
    MewMapHdrSlot& s = g_mew_maphdr[i];
    const uint64_t a = s.base.load(std::memory_order_relaxed);
    if (!a) return;
    if (whi <= a || wlo >= a + 0x40ull) return;
    if (!guest_mapped(a + 0x10, 8)) return;
    uint64_t sz = 0;
    std::memcpy(&sz, reinterpret_cast<const void*>((uintptr_t)(a + 0x10)), 8);
    const bool touch_size = (wlo < a + 0x18ull && whi > a + 0x10ull);
    if (!touch_size) {
        // 落在 map 头其它字段上：可能是邻居越界，一次性记录。
        if (sz < 0x100000000ull) return;
        if (s.bad.exchange(1, std::memory_order_relaxed)) return;
        std::fprintf(stderr,
                     "[maphdr] BAD #%d %s src=%s base=0x%llx _Mysize=0x%llx w=[0x%llx,0x%llx) "
                     "in_fn=0x%llx t=%llums\n",
                     i, why, src, (unsigned long long)a, (unsigned long long)sz,
                     (unsigned long long)wlo, (unsigned long long)whi,
                     (unsigned long long)cur_fn_va(), mew_now_ms());
        std::fflush(stderr);
        return;
    }
    // 碰到 _Mysize 这个 qword：先留基线环，再按"自增序列"记录。
    // v122 实测的形态是 hi32 从 1 长到 0x101 而 lo32 恒 0，所以这里必须逐次打，
    // 不能只打第一次——写者就是那个反复往 +0x14 加 1 的函数。
    X64Ctx* c = cur_ctx_ptr();
    const unsigned n = s.rn.fetch_add(1, std::memory_order_relaxed);
    MewMapHdrRec& r = s.ring[n & 15u];
    r.val = sz; r.in_fn = cur_fn_va();
    r.ret = c ? mew_guest_ret(c) : 0ull; r.t = mew_now_ms();
    static std::atomic<int> inc_n{0};
    if (sz >= 0x100000000ull && inc_n.fetch_add(1, std::memory_order_relaxed) < 200) {
        std::fprintf(stderr,
                     "[maphdrinc] #%d slot=%d %s/%s w=[0x%llx,0x%llx) qval=0x%llx "
                     "lo32=0x%llx hi32=0x%llx in_fn=0x%llx ret=0x%llx t=%llums\n",
                     inc_n.load(std::memory_order_relaxed), i, why, src,
                     (unsigned long long)wlo, (unsigned long long)whi,
                     (unsigned long long)sz,
                     (unsigned long long)(sz & 0xffffffffull),
                     (unsigned long long)(sz >> 32),
                     (unsigned long long)cur_fn_va(),
                     (unsigned long long)(c ? mew_guest_ret(c) : 0ull), mew_now_ms());
        std::fflush(stderr);
    }
}

inline void mew_maphdr_arm(uint64_t a, const char* src) {
    if (!a) return;
    const int n = g_mew_maphdr_n.load(std::memory_order_relaxed);
    for (int i = 0; i < n; ++i) {
        const uint64_t cur = g_mew_maphdr[i].base.load(std::memory_order_relaxed);
        if (cur == a) return;
        if (cur) continue;
        uint64_t e = 0;
        if (g_mew_maphdr[i].base.compare_exchange_strong(e, a, std::memory_order_relaxed)) {
            break;
        }
        if (e == a) return;
    }
    for (int i = 0; i < n; ++i) {
        if (g_mew_maphdr[i].base.load(std::memory_order_relaxed) == a) return;
    }
    if (n >= MEW_MAPHDR_MAX) return;
    uint64_t e = 0;
    if (!g_mew_maphdr[n].base.compare_exchange_strong(e, a, std::memory_order_relaxed)) {
        if (e != a) return;
    }
    g_mew_maphdr_n.store(n + 1, std::memory_order_relaxed);
    uint64_t q[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    if (guest_mapped(a, 0x40)) {
        std::memcpy(q, reinterpret_cast<const void*>((uintptr_t)a), 0x40);
        std::memcpy(g_mew_maphdr[n].snap, reinterpret_cast<const void*>((uintptr_t)a), 0x40);
    }
    g_mew_maphdr[n].base_val.store(q[2], std::memory_order_relaxed);
    std::fprintf(stderr,
                 "[maphdr] arm #%d src=%s base=0x%llx mlf=0x%llx head=0x%llx "
                 "_Mysize=%llu vec=0x%llx/0x%llx/0x%llx _Mask=%llu _Maxidx=%llu t=%llums\n",
                 n, src, (unsigned long long)a, (unsigned long long)(q[0] & 0xffffffffull),
                 (unsigned long long)q[1], (unsigned long long)q[2],
                 (unsigned long long)q[3], (unsigned long long)q[4],
                 (unsigned long long)q[5], (unsigned long long)q[6],
                 (unsigned long long)q[7], mew_now_ms());
}

template <typename T>
inline void mew_maphdr_trap(uint64_t addr, const T& val) {
    if (sizeof(T) == 4) {
        uint32_t v = 0;
        std::memcpy(&v, reinterpret_cast<const void*>(&val), 4);
        if (v == 0x3f800000u) mew_maphdr_arm(addr, "mlf-write");
    }
    const int n = g_mew_maphdr_n.load(std::memory_order_relaxed);
    if (!n) return;
    uint64_t v64 = 0;
    const size_t ncopy = sizeof(T) <= 8 ? sizeof(T) : 8;
    std::memcpy(&v64, reinterpret_cast<const void*>(&val), ncopy);
    const bool suspicious = (sizeof(T) >= 8 && v64 >= 0x100000000ull) ||
                            (sizeof(T) == 4 && v64 != 0) || (sizeof(T) == 2) ||
                            (sizeof(T) == 1);
    if (!suspicious) return;
    for (int i = 0; i < n; ++i) {
        if (g_mew_maphdr[i].base.load(std::memory_order_relaxed))
            mew_maphdr_snap(i, "mem_write", addr, addr + (uint64_t)sizeof(T), "store");
    }
}

inline void mew_maphdr_host_write(uint64_t lo, uint64_t hi, const char* src) {
    if (!lo || hi <= lo) return;
    const int n = g_mew_maphdr_n.load(std::memory_order_relaxed);
    if (!n) return;
    for (int i = 0; i < n; ++i) {
        if (g_mew_maphdr[i].base.load(std::memory_order_relaxed))
            mew_maphdr_snap(i, "host_write", lo, hi, src);
    }
}

inline void mew_maphdr_sweep(const char* why) {
    const int n = g_mew_maphdr_n.load(std::memory_order_relaxed);
    for (int i = 0; i < n; ++i) {
        const uint64_t a = g_mew_maphdr[i].base.load(std::memory_order_relaxed);
        if (!a) continue;
        if (!guest_mapped(a + 0x10, 8)) continue;
        uint64_t sz = 0;
        std::memcpy(&sz, reinterpret_cast<const void*>((uintptr_t)(a + 0x10)), 8);
        if (sz == g_mew_maphdr[i].base_val.load(std::memory_order_relaxed)) continue;
        if (sz < 0x100000000ull) continue;
        if (g_mew_maphdr[i].bad.exchange(1, std::memory_order_relaxed)) continue;
        unsigned char cur[0x40] = {0};
        std::memcpy(cur, reinterpret_cast<const void*>((uintptr_t)a), 0x40);
        std::fprintf(stderr,
                     "[maphdr] BAD #%d via=%s base=0x%llx _Mysize=0x%llx (arm 时 0x%llx) "
                     "changed_bytes=",
                     i, why, (unsigned long long)a, (unsigned long long)sz,
                     (unsigned long long)g_mew_maphdr[i].base_val.load(std::memory_order_relaxed));
        for (int b = 0; b < 0x40; ++b)
            if (cur[b] != g_mew_maphdr[i].snap[b])
                std::fprintf(stderr, "%02x,", b);
        std::fprintf(stderr, " t=%llums\n", mew_now_ms());
        std::fflush(stderr);
    }
}

inline unsigned long long mew_shape_loop_n = 0, mew_shape_dec_n = 0;
// v75：shape 序号访问器（定义放在这里，保证 mew_shape_loop_n 已可见）。
inline unsigned long long mew_shape_seq() { return mew_shape_loop_n; }
// v115：MEW_SHAPECAP=N（默认 0=关）——每条 shape 最多保留 N 条记录。
// 机器码依据（本地 exe 手解，已核对字节）：
//   loopA 0x140b70650 的循环尾在 0x140b7089b：
//       49 8b 46 30        mov  rax, [r14+0x30]      ; end（记录向量尾）
//       80 78 e1 00        cmp  byte [rax-0x1f], 0   ; == 最后一条记录的第 2 字节
//       0f 85 69 ff ff ff  jne  0x140b70812         ; 非 0 继续下一条记录
//   循环体内 0x140b7081c 调解码器、0x140b70860 `add qword [r14+0x30],0x20` 追加记录、
//   0x140b70828 用 [r14+0x38] 做容量检查。
// **不能改写内存**：记录在 append 前由 0x140b70839 的 `mov [rdx+1],cl` 拷贝过去，
// 改写会被下一次拷贝覆盖。所以直接在**那条 1 字节读**上返回 0 —— mem_read 的 v
// 已经在函数开头 memset 成 0，`return v` 就是「读到 0」，loopA 立刻按合法终止退出，
// 不动寄存器、不动内存、不动返回值。
// 目的：effects.swf 有 3,622 个 shape / 5,842 个 tag，按 1.16 shape/s 要 ~3,100 s；
// 封顶后可以跳过解析、直接看「解析完之后引擎做什么」。默认 0 = 关。
inline unsigned long long& mew_shapecap_cnt() {
    static thread_local unsigned long long n = 0;
    return n;
}
inline unsigned long mew_shapecap_cap() {
    static unsigned long cap = 0xFFFFFFFFu;
    if (cap == 0xFFFFFFFFu) {
        cap = 0;
        if (const char* e = std::getenv("MEW_SHAPECAP")) {
            const long v = std::strtol(e, nullptr, 0);
            if (v > 0 && v < 100000) cap = (unsigned long)v;
        }
        if (cap) std::fprintf(stderr, "[shapecap] on cap=%lu\n", cap);
    }
    return cap;
}
// 返回 true = 把这次 1 字节读强制成 0（= 假装最后一条记录已到终止字节）。
inline bool mew_shapecap_read(X64Ctx* ctx, uint64_t addr) {
    const unsigned long cap = mew_shapecap_cap();
    if (!cap || !ctx) return false;
    const uint64_t holder = ctx->r14;
    if (!holder || !guest_mapped(holder + 0x30, 8)) return false;
    uint64_t end = 0;
    std::memcpy(&end, (const void*)((uintptr_t)(holder + 0x30)), 8);
    if (!end || addr != end - 0x1full) return false;      // 只拦「循环条件」那一次读
    unsigned long long& n = mew_shapecap_cnt();
    if (++n <= (unsigned long long)cap) return false;
    static thread_local unsigned long long s_cut = 0;
    if (++s_cut <= 8)
        std::fprintf(stderr, "[shapecap] cut n=%llu end=0x%llx addr=0x%llx\n",
                     n, (unsigned long long)end, (unsigned long long)addr);
    return true;
}

// v119（纯观测）：把「loopA 内」和「shape 之间」的耗时分开。
// loopA 每条记录调一次解码器 0x140b6f980，所以「上一次解码器调用时刻」≈ loopA 收尾时刻：
//   dloop = t_lastdec - t_prev_entry  -> 上一个 shape 在 loopA 里花的时间
//   dpost = t_entry   - t_lastdec     -> 上一个 shape 的收尾/容器插入/调用者逻辑花的时间
// 两个数一分开，283 ms/shape 到底在解码器里还是在 loopA 外面立刻可见。
// 开销：每次解码器调用一次 clock_gettime（29 次/shape），可忽略。
inline unsigned long long& mew_shape_lastdec_t() { static unsigned long long t = 0; return t; }
inline unsigned long long& mew_shape_entry_t() { static unsigned long long t = 0; return t; }

inline void mew_shape_note(uint64_t va, X64Ctx* ctx) {
    if (va != 0x140b70650ull) {
        ++mew_shape_dec_n;
        mew_shape_lastdec_t() = mew_now_ms();
        return;
    }
    const unsigned long long k = ++mew_shape_loop_n;
    const unsigned long long t_entry = mew_now_ms();
    const unsigned long long t_lastdec = mew_shape_lastdec_t();
    const unsigned long long t_prev_entry = mew_shape_entry_t();
    static unsigned long long p_dloop = 0, p_dpost = 0;
    p_dloop = (t_prev_entry && t_lastdec > t_prev_entry) ? (t_lastdec - t_prev_entry) : 0;
    p_dpost = t_lastdec ? (t_entry - t_lastdec) : 0;
    mew_shape_entry_t() = t_entry;
    mew_shapecap_cnt() = 0;   // 每个 shape 重新计记录数
    const uint64_t holder = ctx->rdx;
    uint64_t s = 0;
    if (holder && guest_mapped(holder, 8))
        std::memcpy(&s, (const void*)((uintptr_t)holder), 8);
    int32_t pos = -1;
    unsigned bitpos = 0;
    uint64_t buf = 0;
    if (s && guest_mapped(s, 0x18)) {
        std::memcpy(&pos, (const void*)((uintptr_t)(s + 8)), 4);
        std::memcpy(&bitpos, (const void*)((uintptr_t)(s + 0xc)), 1);
        std::memcpy(&buf, (const void*)((uintptr_t)(s + 0x10)), 8);
    }
    // v76：游标每次都记（几次普通读，不拿锁）；但分配尺寸**只在该 buffer 第一次出现时查**，
    // 因为 g_guest_heap.block_size_of 内部要拿堆的 mutex，每条 shape 都查会拖慢解码、
    // 污染停读时点（解码约 11,200 次/秒，形状几千个，锁竞争是实打实的）。
    mew_last_shape_pos = pos;
    mew_last_shape_bitpos = bitpos;
    mew_last_shape_buf = buf;
    static unsigned long long s_alloc_buf = 0ull;
    if (buf != s_alloc_buf) {
        size_t a2 = 0;
        mew_last_shape_alloc = (buf && g_guest_heap.block_size_of(buf, a2))
                                   ? (unsigned long long)a2 : 0ull;
        s_alloc_buf = buf;
    }
    // v114：从「k<=20 或每 2000 个一行」改成「k<=20 或每 100 个一行」，并带增量。
    // 理由：v111 只有 n=20 和 n=2000 两行，无法判断 3.3 KB/s 是恒速还是随 n 变慢。
    // 恒速 → 每条记录成本固定（开销在解释器/访存 hook）；
    // 逐段变慢 → guest 侧 O(n²)（记录表长大以后每次插入都变贵），两种修法完全不同。
    if (!(k <= 20ull || (k % 100ull) == 0)) return;
    static unsigned long long p_k = 0, p_dec = 0, p_t = 0;
    static long long p_pos = 0;
    const unsigned long long dk = k - p_k;
    const long long dpos = p_pos ? ((long long)pos - p_pos) : 0;
    const unsigned long long ddec = mew_shape_dec_n - p_dec;
    const unsigned long long now_ms = mew_now_ms();
    const unsigned long long dms = p_t ? (now_ms - p_t) : 0;
    // v115：进程 CPU 时间（clock()，CLOCKS_PER_SEC=1e6）。和 dms 一比就能定性：
    //   dcpu ≈ dms  → 解析真的在算（瓶颈在解释器/访存 hook，方向是减工作量）；
    //   dcpu ≪ dms  → 解析在等（锁/条件变量/渲染方），方向是找等待点。
    // 只随 [shape] 行采样（每 100 个 shape 一次），开销可忽略。
    static double p_cpu = 0.0;
    const double cpu_ms = (double)std::clock() * 1000.0 / (double)CLOCKS_PER_SEC;
    const double dcpu = p_cpu > 0.0 ? (cpu_ms - p_cpu) : 0.0;
    p_cpu = cpu_ms;
    p_k = k; p_pos = (long long)pos; p_dec = mew_shape_dec_n; p_t = now_ms;
    size_t asz = 0;
    const bool have = buf && g_guest_heap.block_size_of(buf, asz);
    std::fprintf(stderr,
                 "[shape] n=%llu out=0x%llx holder=0x%llx s=0x%llx pos=%d bitpos=%u "
                 "buf=0x%llx alloc=%zu dec=%llu t=%llums dk=%llu dpos=%lld ddec=%llu dms=%llu "
                 "dloop=%llu dpost=%llu cpu=%.0f dcpu=%.0f\n",
                 k, (unsigned long long)ctx->rcx, (unsigned long long)holder,
                 (unsigned long long)s, (int)pos, bitpos, (unsigned long long)buf,
                 have ? asz : (size_t)0, mew_shape_dec_n, now_ms,
                 dk, dpos, ddec, dms, p_dloop, p_dpost, cpu_ms, dcpu);
    mew_maphdr_sweep("shape");
}

// v68：正常路径发布方 0x140a3a600 的入口计数（纯诊断）。
// 来由：把 rip 相对寻址的扫描补上「无 REX 前缀」那半边之后，flag 0x1413c4758 的
// 引用者从 1 个变成 4 个：0x140a3a600 / 0x140a3ad50 / 0x140a3ae10 / 0x140a3ae23。
// 其中只有 0x140a3a600 有**直接调用者**（0x14095195b、0x14095209a，各在 0x14095xxxx
// 的线程/任务派发区），所以它才是正常路径上的发布方；0x140a3ae23 只在退出那一刻跑过
// 一次（run 46283545688 实测 [gate] 0 -> 1 只出现 1 次，紧挨着 ExitProcess(3)）。
// 判据：
//   pub6 == 0           -> 正常发布方一次都没被调用，问题在它的两个调用点没走到；
//   pub6 > 0 且 flag 0  -> 调了但没置位，查它内部的写/clamp；
//   pub6 > 0 且 flag 变 -> 发布正常，卡点在消费侧（0x140a3ad50 的 while 退出条件）。
inline unsigned long long mew_pub6_n = 0;
inline void mew_pub_note(uint64_t va, X64Ctx* ctx) {
    (void)va;
    const unsigned long long k = ++mew_pub6_n;
    if (!(k <= 60ull || (k % 200ull) == 0)) return;
    uint32_t flag = 0;
    const bool ok = guest_mapped(0x1413c4758ull, 4);
    if (ok) std::memcpy(&flag, reinterpret_cast<const void*>((uintptr_t)0x1413c4758ull), 4);
    std::fprintf(stderr,
                 "[pub6] k=%llu flag=%u(ok=%d) rcx=0x%llx rdx=0x%llx r8=0x%llx "
                 "ret=0x%llx rsp=0x%llx t=%llums\n",
                 k, flag, ok ? 1 : 0,
                 (unsigned long long)ctx->rcx, (unsigned long long)ctx->rdx,
                 (unsigned long long)ctx->r8, (unsigned long long)mew_guest_ret(ctx),
                 (unsigned long long)ctx->rsp, mew_now_ms());
}

// ===== v121：字形表入口 0x140a58b30 + 桶数请求 0x1400a30e0 的观测（纯诊断）=====
// 0x140a58b30 逐字节解出来不是「流上的 strlen」，而是一张字形表：
//   align(); count = read_u16();                     // count = 表项数
//   do {
//       align();
//       code = read_u16();                           // 字形码
//       name = buf + pos;                            // NUL 结尾的名字（真实数据）
//       pos  = pos + 2 + strlen(name);
//       map.emplace(std::string(name,len))->field_0x30 = code;   // map = [[this+0x30]+0x40]
//   } while (--count);
// v119 实测该函数全程只进 1 次（shape 2900），第一次插入就抛 length_error；
// 而 0x1400a30e0 = _Min_buckets(_Mysize+1)，收到的 rdx = 0x10100000001，也就是
// 进这个函数之前 map 的 _Mysize 已经是 0x10100000000。
// v111（根本没进 0x140a58b30）、v112（进了但 strbound 一次没响）、v119 三次崩溃的
// map 头逐字节同构（+0x00=1.0f、+0x08=head、+0x30=7、+0x38=8），所以这是确定性
// 缺陷而不是随机踩内存，也和 strbound 守卫无关。
// 这里只回答两个问题：(1) 进 0x140a58b30 时 map 是不是已经坏；(2) _List 里真正
// 挂了几个节点 —— 若列表只有几个节点而 _Mysize=2^40，那 _Mysize 是被写坏的。
// ===== v122：抓「谁把 _Mysize 写成 0x10100000000」的写者（纯观测）=====
// v119 三次崩溃的 map 头同构，_Mysize = 0x0000010100000000：低 32 位 0、高 32 位
// 0x101(257)。这形态不像「解析累加出来的巨大数」，更像一次 4 字节写落进了 8 字节
// 字段的高半。两种抓法：
//   [1] 值陷阱：写 8 字节 0x0000010100000000 或写 4 字节 0x101 —— 与地址无关，
//       所以即使写在进 0x140a58b30 之前也能抓到；
//   [2] 范围陷阱：[glyph] 入口把 map..map+0x40 armed 起来，之后落进这段的写全记。
// 两条都只记 (addr,size,val,in_fn,ret)，不改任何内存。
// v122：按「tag 分派次数」给 sink 的 map 元素数做时间线。
// 0x140a2e990 每解析一个 tag 就进一次，第三实参 r8 = [caller+0x38] = sink，
// 而 map 在 sink+0x40、_Mysize 在 map+0x10 = sink+0x50。只要值一变就打一行，
// 就能把「哪次 tag 之后 _Mysize 变成 0x10100000000」钉出来；若第一条采样就已经
// 是坏值，说明在第一次 tag 分派之前（reader 构造/文件装载）就坏了。
inline void mew_sink_note(uint64_t va, X64Ctx* ctx) {
    if (va != 0x140a2e990ull || !ctx) return;
    static uint64_t last_size = 0;
    static unsigned long long ndisp = 0;
    static std::atomic<int> shot{0};
    ++ndisp;
    const uint64_t sink = ctx->r8;
    if (!sink || !guest_mapped(sink, 0x60)) return;
    // v123：这里是最早能拿到真 map 地址的地方（tag 分派第三实参 r8 = sink）。
    // v122 实测 map+0x14 上的 u32 在 tag #1181→#1348 之间从 1 长到 0x101，
    // 所以必须 arm 上，让之后每次往 +0x14 的写都带上 in_fn 记下来。
    mew_maphdr_arm(sink + 0x40ull, "sink-tag");
    uint64_t sz = 0;
    std::memcpy(&sz, reinterpret_cast<const void*>((uintptr_t)(sink + 0x50)), 8);
    if (sz == last_size) return;
    last_size = sz;
    if (shot.fetch_add(1, std::memory_order_relaxed) >= 24) return;
    std::fprintf(stderr,
                 "[sink] disp=%llu sink=0x%llx _Mysize=0x%llx lo32=0x%llx hi32=0x%llx t=%llums\n",
                 ndisp, (unsigned long long)sink, (unsigned long long)sz,
                 (unsigned long long)(sz & 0xffffffffull),
                 (unsigned long long)(sz >> 32), mew_now_ms());
}

inline uint64_t& mew_mapw_lo() { static uint64_t v = 0; return v; }
inline uint64_t& mew_mapw_hi() { static uint64_t v = 0; return v; }

inline void mew_mapw_log(uint64_t addr, uint64_t val, unsigned size, const char* why) {
    static std::atomic<int> n{0};
    if (n.fetch_add(1, std::memory_order_relaxed) >= 400) return;
    X64Ctx* c = cur_ctx_ptr();
    std::fprintf(stderr,
                 "[mapw] %s addr=0x%llx size=%u val=0x%llx in_fn=0x%llx ret=0x%llx t=%llums\n",
                 why, (unsigned long long)addr, size, (unsigned long long)val,
                 (unsigned long long)cur_fn_va(),
                 (unsigned long long)(c ? mew_guest_ret(c) : 0ull), mew_now_ms());
}

template <typename T>
inline void mew_mapw_trap(uint64_t addr, const T& val) {
    uint64_t v = 0;
    if (sizeof(T) <= 8) std::memcpy(&v, reinterpret_cast<const void*>(&val), sizeof(T));
    if (sizeof(T) == 8) {
        if (v == 0x0000010100000000ull) mew_mapw_log(addr, v, 8, "val64");
        else if ((v >> 32) == 0x101ull) mew_mapw_log(addr, v, 8, "hi101");
    } else if (sizeof(T) == 4) {
        if ((uint32_t)v == 0x00000101u) mew_mapw_log(addr, v, 4, "val32");
    }
    const uint64_t lo = mew_mapw_lo();
    if (lo && addr + (uint64_t)sizeof(T) > lo && addr < mew_mapw_hi())
        mew_mapw_log(addr, v, (unsigned)sizeof(T), "range");
}

inline void mew_hash_list_dump(const char* tag, uint64_t head) {
    if (!head || !guest_mapped(head, 16)) {
        std::fprintf(stderr, "[%s]   list head=0x%llx unmapped\n",
                     tag, (unsigned long long)head);
        return;
    }
    uint64_t nx = 0;
    std::memcpy(&nx, reinterpret_cast<const void*>((uintptr_t)head), 8);
    std::fprintf(stderr, "[%s]   list first_next=0x%llx empty=%d\n", tag,
                 (unsigned long long)nx, (nx == head) ? 1 : 0);
    int k = 0, printed = 0;
    while (nx && nx != head && k < 64 && guest_mapped(nx, 0x40)) {
        ++k;
        if (printed < 3) {
            ++printed;
            const uint64_t key = nx + 0x10;   // std::_List_node<pair<const string,_T>>: 载荷 +0x10
            uint64_t ssz = 0, sptr = 0;
            if (guest_mapped(key, 32)) {
                std::memcpy(&sptr, reinterpret_cast<const void*>((uintptr_t)key), 8);
                std::memcpy(&ssz, reinterpret_cast<const void*>((uintptr_t)(key + 0x10)), 8);
            }
            char tmp[40];
            std::memset(tmp, 0, sizeof(tmp));
            const uint64_t data = (ssz <= 15) ? key : sptr;
            size_t n = (ssz < 31) ? (size_t)ssz : 31;
            if (n && guest_mapped(data, n)) {
                std::memcpy(tmp, reinterpret_cast<const void*>((uintptr_t)data), n);
                for (size_t b = 0; b < n; ++b) {
                    const unsigned char ch = (unsigned char)tmp[b];
                    if (ch < 0x20 || ch > 0x7e) tmp[b] = '.';
                }
            }
            std::fprintf(stderr, "[%s]   list[%d] node=0x%llx keylen=%llu key=\"%s\"\n",
                         tag, k, (unsigned long long)nx,
                         (unsigned long long)ssz, tmp);
        }
        uint64_t nn = 0;
        std::memcpy(&nn, reinterpret_cast<const void*>((uintptr_t)nx), 8);
        nx = nn;
    }
    std::fprintf(stderr, "[%s]   list walked nodes=%d (cap 64)\n", tag, k);
}

inline void mew_glyph_note(uint64_t va, X64Ctx* ctx) {
    if (va != 0x140a58b30ull || !ctx) return;
    static std::atomic<int> hits{0};
    if (hits.fetch_add(1, std::memory_order_relaxed) >= 8) return;
    const uint64_t self = ctx->rcx;
    if (!guest_mapped(self, 0x40)) {
        std::fprintf(stderr, "[glyph] self=0x%llx unmapped\n", (unsigned long long)self);
        return;
    }
    int32_t pos = 0, bitpos = 0;
    uint64_t buf = 0, sink = 0;
    std::memcpy(&pos, reinterpret_cast<const void*>((uintptr_t)(self + 0x10)), 4);
    std::memcpy(&bitpos, reinterpret_cast<const void*>((uintptr_t)(self + 0x14)), 4);
    std::memcpy(&buf, reinterpret_cast<const void*>((uintptr_t)(self + 0x18)), 8);
    std::memcpy(&sink, reinterpret_cast<const void*>((uintptr_t)(self + 0x30)), 8);
    // v124：sink 是不是自己的块起点、块多大。v122 实测 sink=0x22ff7020 / buf=0x22ff7820
    // 差值正好 0x800；若 block_size_of(sink) 也返回 0x800，则 map(sink+0x40) 完全落在
    // reader 自己的分配里，"邻居越界"整条支线可以直接关掉。
    size_t sink_alloc = 0;
    const int sink_is_start = (sink != 0 && g_guest_heap.block_size_of(sink, sink_alloc)) ? 1 : 0;
    long long count16 = -1;
    if (buf && pos >= 0 && guest_mapped(buf + (uint64_t)pos, 2)) {
        uint16_t c16 = 0;
        std::memcpy(&c16, reinterpret_cast<const void*>((uintptr_t)(buf + (uint64_t)pos)), 2);
        count16 = (long long)c16;
    }
    std::fprintf(stderr,
                 "[glyph] self=0x%llx sink=0x%llx buf=0x%llx pos=%d bitpos=%d count16=%lld "
                 "sink_in_heap=%d self_in_heap=%d sink_start=%d sink_alloc=%zu "
                 "sink_to_buf=%lld ret=0x%llx t=%llums\n",
                 (unsigned long long)self, (unsigned long long)sink,
                 (unsigned long long)buf, (int)pos, (int)bitpos, count16,
                 (sink && g_guest_heap.contains(sink, 0x80)) ? 1 : 0,
                 sink_is_start, sink_alloc,
                 (buf && sink) ? (long long)(buf - sink) : 0ll,
                 g_guest_heap.contains(self, 0x38) ? 1 : 0,
                 (unsigned long long)mew_guest_ret(ctx), mew_now_ms());
    // v122：sink 是不是独立分配起点、多大、和 buf 之间有没有缝。
    // block_size_of 只认「分配起点」，所以 sink 命中就说明它是自己的一个块；
    // gap = buf - (sink + sink_sz)：0 表示 reader 块紧贴文件缓冲（缓冲下溢就会
    // 打到这里），>0 表示中间还有别的块，<0 说明 sink 落在包含 buf 的那个大块内部。
    {
        size_t ssz = 0, selfsz = 0;
        const bool s_start = (sink != 0) && g_guest_heap.block_size_of(sink, ssz);
        const bool f_start = g_guest_heap.block_size_of(self, selfsz);
        long long gap = -1;
        if (s_start && buf) gap = (long long)buf - (long long)(sink + (uint64_t)ssz);
        std::fprintf(stderr,
                     "[glyph]   sink_alloc_start=%d sink_sz=%zu self_alloc_start=%d self_sz=%zu "
                     "gap_to_buf=%lld\n",
                     s_start ? 1 : 0, ssz, f_start ? 1 : 0, selfsz, gap);
    }
    if (!sink || !guest_mapped(sink, 0x80)) return;
    // v123：把 reader 自己的头 0x60 也抄下来。map 在 sink+0x40，所以 sink+0x00..0x3f
    // 是 reader 的其他成员：+0x00 是不是有效 vtable（.rdata 里的形如 0x141xxxxxx）、
    // +0x08/+0x10/+0x18 是否像内嵌 BitStream。若这几格是载荷数据而不是指针，
    // 就说明 reader 本身没构造（构造缺失），"谁写了 _Mysize" 这个问法就此作废。
    {
        uint64_t rq[12] = {0};
        std::memcpy(rq, reinterpret_cast<const void*>((uintptr_t)sink), sizeof(rq));
        for (int i = 0; i < 12; ++i)
            std::fprintf(stderr, "[glyph]   sink+0x%02x = 0x%016llx\n",
                         i * 8, (unsigned long long)rq[i]);
    }
    const uint64_t map = sink + 0x40;
    if (!guest_mapped(map, 0x40)) return;
    uint64_t q[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    std::memcpy(q, reinterpret_cast<const void*>((uintptr_t)map), sizeof(q));
    for (int i = 0; i < 12; ++i)
        std::fprintf(stderr, "[glyph]   map+0x%02x = 0x%016llx\n",
                     i * 8, (unsigned long long)q[i]);
    std::fprintf(stderr, "[glyph]   _Mysize(=map+0x10)=%llu  _Mask(=map+0x30)=%llu  _Maxidx(=map+0x38)=%llu\n",
                 (unsigned long long)q[2], (unsigned long long)q[6],
                 (unsigned long long)q[7]);
    std::fprintf(stderr, "[glyph]   _Mysize lo32=0x%08llx hi32=0x%08llx\n",
                 (unsigned long long)(q[2] & 0xffffffffull),
                 (unsigned long long)(q[2] >> 32));
    mew_hash_list_dump("glyph", q[1]);
    mew_mapw_lo() = map;
    mew_mapw_hi() = map + 0x40;
    std::fprintf(stderr, "[mapw] armed [0x%llx,0x%llx)\n",
                 (unsigned long long)map, (unsigned long long)(map + 0x40));

    // v124：可选语义修复（MEW_MAPFIX=1）。只认「_Mysize >= 2^32」这一种坏法。
    if (mew_mapfix() && q[2] >= 0x100000000ull) {
        uint64_t head = q[1], cnt = 0;
        for (int k = 0; k < 8192 && head && guest_mapped(head, 16); ++k) {
            uint64_t nx = 0;
            std::memcpy(&nx, reinterpret_cast<const void*>((uintptr_t)head), 8);
            if (!nx || nx == head || nx == q[1]) break;
            ++cnt;
            head = nx;
            if (cnt > 4096) break;
        }
        const uint64_t before = q[2];
        std::memcpy(reinterpret_cast<void*>((uintptr_t)(map + 0x10)), &cnt, 8);
        uint64_t after = 0;
        std::memcpy(&after, reinterpret_cast<const void*>((uintptr_t)(map + 0x10)), 8);
        std::fprintf(stderr,
                     "[mapfix] _Mysize 0x%llx -> %llu (walked nodes), readback=%llu, "
                     "Mask=%llu Maxidx=%llu t=%llums\n",
                     (unsigned long long)before, (unsigned long long)cnt,
                     (unsigned long long)after, (unsigned long long)q[6],
                     (unsigned long long)q[7], mew_now_ms());
        std::fflush(stderr);
    }
}

// _Min_buckets 的真实形态（0x1400a30e0 首 0x50 字节逐字节解出来的）：
//   cvtsi2ss xmm1, rdx ; divss xmm1,[rcx] ; cvttss2si ecx,xmm1 ; cmp ecx,0x80000000
// 所以 rdx = 请求容量 = _Mysize+1，[rcx] = _Max_load_factor。rdx 一超过 2^31，
// cvttss2si 就回 integer indefinite 0x80000000，再被 0x140062450 当 2^63 量级抛
// length_error。v119 的那个 0x10100000001 正是这么来的。
// 这里只记一串请求值：正常应当是 2,4,8,... 的倍增；一旦某次直接是 2^40 量级，
// 说明 map 的元素数在更早的地方被写坏了，而不是桶数算错。
struct MewMinbEnt { uint64_t sz; uint64_t obj; };
inline void mew_minb_note(uint64_t va, X64Ctx* ctx) {
    if (va != 0x1400a30e0ull || !ctx) return;
    static MewMinbEnt ring[16];
    static std::atomic<unsigned> idx{0};
    const uint64_t sz = ctx->rdx, obj = ctx->rcx;
    const unsigned i = idx.fetch_add(1, std::memory_order_relaxed);
    ring[i & 15].sz = sz;
    ring[i & 15].obj = obj;
    // v124：MEW_MAPFIX=1 时在**失败点**做语义修复，而不是在字形入口。
    // 好处是不依赖"坏值什么时候产生"：只要 _Min_buckets 收到 2^32 量级的请求，
    // 就地把请求值换成真实节点数+1，并把 _Mysize 一起改回去，后续自增才是对的。
    // 这是恢复不变量（map 在 v121/v122 都走到 0 个节点，正确值就是 0），不是抹平坏值；
    // 每修一次都打一行 [mapfix]，结束时核对次数与位置。
    if (mew_mapfix() && sz >= 0x100000000ull && obj && guest_mapped(obj, 0x40)) {
        uint64_t head = 0;
        std::memcpy(&head, reinterpret_cast<const void*>((uintptr_t)(obj + 0x08)), 8);
        uint64_t cnt = 0, cur = head;
        for (int k = 0; k < 8192 && cur && guest_mapped(cur, 16); ++k) {
            uint64_t nx = 0;
            std::memcpy(&nx, reinterpret_cast<const void*>((uintptr_t)cur), 8);
            if (!nx || nx == cur || nx == head) break;
            ++cnt;
            cur = nx;
            if (cnt > 4096) break;
        }
        const uint64_t fixed = cnt + 1;
        ctx->rdx = fixed;
        std::memcpy(reinterpret_cast<void*>((uintptr_t)(obj + 0x10)), &cnt, 8);
        std::fprintf(stderr,
                     "[mapfix] minb rdx 0x%llx -> %llu (nodes=%llu) obj=0x%llx "
                     "ret=0x%llx t=%llums\n",
                     (unsigned long long)sz, (unsigned long long)fixed,
                     (unsigned long long)cnt, (unsigned long long)obj,
                     (unsigned long long)mew_guest_ret(ctx), mew_now_ms());
        std::fflush(stderr);
        ring[i & 15].sz = fixed;
        return;
    }
    if (sz <= (1ull << 20)) return;   // 1M 以下不关心（正常表的桶数远小于它）
    static std::atomic<int> shot{0};
    if (shot.fetch_add(1, std::memory_order_relaxed) >= 4) return;
    std::fprintf(stderr, "[minb] #%u sz=0x%llx obj=0x%llx ret=0x%llx t=%llums\n",
                 i, (unsigned long long)sz, (unsigned long long)obj,
                 (unsigned long long)mew_guest_ret(ctx), mew_now_ms());
    std::fprintf(stderr, "[minb]   最近 16 次 _Min_buckets 请求（旧 -> 新）：\n");
    for (int j = 15; j >= 0; --j) {
        const MewMinbEnt& e = ring[(i - (unsigned)j) & 15];
        std::fprintf(stderr, "[minb]     sz=0x%llx obj=0x%llx\n",
                     (unsigned long long)e.sz, (unsigned long long)e.obj);
    }
}

template <typename T>
inline T mem_read(X64Ctx* ctx, uint64_t guest_addr) {
    T v;
    std::memset(&v, 0, sizeof(T));
    // v113 窄守卫：只对「cur_fn==0x140a58b30 的 1 字节读」生效，buf 不是分配起点时
    // fail-open（不动行为）。两条判据：
    //   (a) 读越过 buf+casz  —— 块尾就是 strlen 该停的地方；
    //   (b) 距扫描起点超过 cap（默认 64 KB）—— 不依赖 block_size_of 是否认识 buf，
    //       覆盖「扫描停在某个巨大分配内部」那种 over<=0 的情形。
    if (sizeof(T) == 1 && mew_strbound_on() && cur_fn_va() == 0x140a58b30ull) {
        const uint64_t s = mew_bitstream_slots().rcx_;   // 入口快照 rcx = this
        if (s && guest_mapped(s, 0x20)) {
            int32_t gpos = 0; uint64_t gbuf = 0;
            std::memcpy(&gpos, reinterpret_cast<const void*>((uintptr_t)(s + 0x10)), sizeof(gpos));
            std::memcpy(&gbuf, reinterpret_cast<const void*>((uintptr_t)(s + 0x18)), sizeof(gbuf));
            if (gbuf && gpos >= 0 && guest_addr >= gbuf) {
                const uint64_t scan_off = guest_addr - (gbuf + (uint64_t)(int64_t)gpos);
                if (scan_off > mew_strbound_cap()) {
                    static unsigned long long lb_n = 0;
                    if (lb_n++ < 12)
                        std::fprintf(stderr,
                                     "[strbound] cap #%llu addr=0x%llx scan_off=%llu cap=%llu pos=%d\n",
                                     lb_n, (unsigned long long)guest_addr,
                                     (unsigned long long)scan_off,
                                     (unsigned long long)mew_strbound_cap(), (int)gpos);
                    return v;
                }
                size_t gcasz = 0;
                if (g_guest_heap.block_size_of(gbuf, gcasz) && gcasz) {
                    if (guest_addr >= gbuf + (uint64_t)gcasz) {
                        static unsigned long long sb_n = 0;
                        if (sb_n++ < 12)
                            std::fprintf(stderr,
                                         "[strbound] #%llu addr=0x%llx off=%lld casz=%zu pos=%d\n",
                                         sb_n, (unsigned long long)guest_addr,
                                         (long long)(guest_addr - gbuf), gcasz, (int)gpos);
                        return v;
                    }
                }
            }
        }
    }
    // v115：loopA 的记录封顶（默认关）。只拦 cur_fn==0x140b70650 的 1 字节读，
    // 且只有当读地址正好等于 [r14+0x30]-0x1f（= 循环条件那条）时才可能返回 0。
    if (sizeof(T) == 1 && cur_fn_va() == 0x140b70650ull && mew_shapecap_read(ctx, guest_addr))
        return v;
    if (mew_sitch_on()) mew_sitch_tick(ctx);
    if (mew_bitcap_family(cur_fn_va())) {
        mew_bitcap_diag_tick();
        mew_fam_heartbeat(ctx);
        if (mew_bitprobe_on()) mew_bitprobe_read(ctx, guest_addr, sizeof(T));
        if (mew_bs_ring_on()) mew_bs_ring_probe(ctx, guest_addr, sizeof(T));
        if (mew_bitcap_on() && mew_bitcap_overflow(ctx, guest_addr, sizeof(T))) return v;
    }
    if (mew_safe_mem() && !guest_mapped(guest_addr, sizeof(T))) {
        // v20 定向计数：全局 logged<20 只留下「前 20 次」，而 run 46212752101 停摆时
        // 主线程就卡在 0x140b6ef10 -> 0x140b6ebc0 反复读 NULL+0x54/0x55 上，
        // 停摆后的采样栈（#8..#14）有 5 次落在 0x1409a8f30、last_pc 多次在 0x140b6f1xx。
        // 这里单独数它，每 20 万次打一行 —— 数字本身就是「在自旋」的直接证据。
        mew_spin_hit(cur_fn_va(), guest_addr);
        if (cur_fn_va() == 0x140b6ebc0ull) {
            static unsigned long long sp_n = 0;
            ++sp_n;
            if (sp_n == 1 || (sp_n % 200000ull) == 0)
                std::fprintf(stderr,
                             "[safe-spin] in_fn=0x140b6ebc0 hits=%llu addr=0x%llx size=%zu "
                             "rcx=0x%llx rsi=0x%llx rsp=0x%llx\n",
                             sp_n, (unsigned long long)guest_addr, sizeof(T),
                             (unsigned long long)ctx->rcx, (unsigned long long)ctx->rsi,
                             (unsigned long long)ctx->rsp);
        }
        static int logged = 0;
        if (logged < 20) {
            std::fprintf(stderr,
                         "[SAFE] unmapped read addr=0x%llx size=%zu in_fn=0x%llx ret=0x%llx "
                         "rax=0x%llx rcx=0x%llx rdx=0x%llx rbx=0x%llx rsi=0x%llx rdi=0x%llx rbp=0x%llx rsp=0x%llx api=%s pc=0x%llx\n",
                         (unsigned long long)guest_addr, sizeof(T),
                         (unsigned long long)cur_fn_va(),
                         (unsigned long long)mew_guest_ret(ctx),
                         (unsigned long long)ctx->rax, (unsigned long long)ctx->rcx,
                         (unsigned long long)ctx->rdx, (unsigned long long)ctx->rbx,
                         (unsigned long long)ctx->rsi, (unsigned long long)ctx->rdi,
                         (unsigned long long)ctx->rbp, (unsigned long long)ctx->rsp,
                         cur_api_name()[0] ? cur_api_name() : "-",
                         (unsigned long long)last_mem_pc());
            if (logged < 3) call_trace().dump("safe-mem");
            if (logged < 8) mew_stack_scan("safe", ctx->rsp, 48);
            ++logged;
        }
        if (mew_safe_mem_abort()) {
            std::fprintf(stderr,
                         "[SAFE-ABORT] unmapped read addr=0x%llx size=%zu in_fn=0x%llx pc=0x%llx -> _Exit(86)\n",
                         (unsigned long long)guest_addr, sizeof(T),
                         (unsigned long long)cur_fn_va(), (unsigned long long)last_mem_pc());
            std::fflush(stderr);
            std::_Exit(86);
        }
        return v;
    }
    std::memcpy(&v, reinterpret_cast<const void*>(guest_addr + ctx->mem_bias), sizeof(T));
    if (mew_watch_hit(guest_addr, sizeof(T)) && mew_watch_allow(guest_addr)) {
        // 每地址独立预算（MEW_WATCH_N，默认 240）：以前是所有地址共用一个 static 计数，
        // 读侧打满之后写侧还在、读侧全瞎。
        std::fprintf(stderr, "[watch] R addr=0x%llx size=%zu val=0x%llx in_fn=0x%llx\n",
                     (unsigned long long)guest_addr, sizeof(T),
                     (unsigned long long)mew_bits(&v, sizeof(T)),
                     (unsigned long long)cur_fn_va());
    }
    return v;
}

template <typename T>
inline void mem_write(X64Ctx* ctx, uint64_t guest_addr, T val) {
    mew_mapw_trap(guest_addr, val);
    mew_maphdr_trap(guest_addr, val);
    if (mew_safe_mem() && !guest_mapped(guest_addr, sizeof(T))) {
        static int logged = 0;
        if (logged < 20) {
            std::fprintf(stderr,
                         "[SAFE] unmapped write addr=0x%llx size=%zu in_fn=0x%llx ret=0x%llx "
                         "rax=0x%llx rcx=0x%llx rdx=0x%llx rbx=0x%llx rsi=0x%llx rdi=0x%llx rbp=0x%llx rsp=0x%llx api=%s pc=0x%llx\n",
                         (unsigned long long)guest_addr, sizeof(T),
                         (unsigned long long)cur_fn_va(),
                         (unsigned long long)mew_guest_ret(ctx),
                         (unsigned long long)ctx->rax, (unsigned long long)ctx->rcx,
                         (unsigned long long)ctx->rdx, (unsigned long long)ctx->rbx,
                         (unsigned long long)ctx->rsi, (unsigned long long)ctx->rdi,
                         (unsigned long long)ctx->rbp, (unsigned long long)ctx->rsp,
                         cur_api_name()[0] ? cur_api_name() : "-",
                         (unsigned long long)last_mem_pc());
            if (logged < 3) call_trace().dump("safe-mem-w");
            ++logged;
        }
        if (mew_safe_mem_abort()) {
            std::fprintf(stderr,
                         "[SAFE-ABORT] unmapped write addr=0x%llx size=%zu in_fn=0x%llx pc=0x%llx -> _Exit(86)\n",
                         (unsigned long long)guest_addr, sizeof(T),
                         (unsigned long long)cur_fn_va(), (unsigned long long)last_mem_pc());
            std::fflush(stderr);
            std::_Exit(86);
        }
        return;
    }
    std::memcpy(reinterpret_cast<void*>(guest_addr + ctx->mem_bias), &val, sizeof(T));
    if (mew_watch_hit(guest_addr, sizeof(T)) && mew_watch_allow(guest_addr)) {
        std::fprintf(stderr, "[watch] W addr=0x%llx size=%zu val=0x%llx in_fn=0x%llx\n",
                     (unsigned long long)guest_addr, sizeof(T),
                     (unsigned long long)mew_bits(&val, sizeof(T)),
                     (unsigned long long)cur_fn_va());
    }
}

// ---------------- 阶段 3 占位与日志 ----------------
// MEW_UNIMPL_CONTINUE=1 时只记录并返回（用于批量收集缺失项），否则中止
//
// 长跑（rc=124 被 timeout 杀掉）时逐行打印会淹掉日志、也没法一眼看出「还差哪些 API」。
// 所以每条占位同时记进聚合表，退出/收到 SIGTERM 前打一张聚合表。
// 统计表：无锁 + 信号安全。
//
// 为什么不再用 std::mutex（run 46172975599 的教训）：
//   [UNIMPL TABLE] skipped (timeout): 统计锁被占用 —— 一次就把 UNIMPL API /
//   UNIMPL FUNC / API CALL TABLE 三张表全丢了，而「glClear 到底调过几次」这个
//   判据只在 API CALL TABLE 里。
//   根因不是「别的线程占着锁」，而是 SIGTERM 处理器**打断了正持有这把锁的线程**：
//   主线程在 SleepConditionVariableSRW 上每秒 6.8 万次进 mew_api_hit，
//   信号随便落在临界区里，try_lock 就必然失败，而且再等也等不到。
//   同源的第二个坑是 fprintf 自己要抢 stderr 的 FILE 锁，同线程重入照样死。
// 所以改成：
//   1) 计数走定长开放寻址表 + atomic，全程不持锁；附带好处是把空转热路径上
//      原来「每调一次 API 就 mutex + std::map<std::string> 一次 malloc」彻底去掉；
//   2) 打表只做「读定长数组 + write(2, ...)」，不 malloc、不碰 stdio 锁，
//      全部是 async-signal-safe 的调用，任何时候被信号打断都能把表打完。
inline constexpr size_t MEW_STAT_SLOTS = 1024;  // 2 的幂；UNIMPL API 的 distinct 约 6–40
inline constexpr size_t MEW_CALL_SLOTS = 1024;  // 2 的幂；API CALL 的 distinct 约 120
inline constexpr size_t MEW_FUNC_SLOTS = 256;   // 2 的幂；UNIMPL FUNC 的 distinct 约 6

struct MewStatSlot {
    std::atomic<const char*> name{nullptr};  // 只成功 CAS 一次，之后只读
    std::atomic<unsigned long long> count{0};
};
struct MewFuncSlot {
    std::atomic<unsigned long long> va{0};   // 0 = 空槽（guest 里没有 VA=0 的代码）
    std::atomic<unsigned long long> count{0};
};

// 永不析构：真线程下 ExitProcess -> std::exit 时 worker 可能还在计数。
inline MewStatSlot* mew_unimpl_api_slots() {
    static auto* t = new MewStatSlot[MEW_STAT_SLOTS];
    return t;
}
inline MewStatSlot* mew_api_call_slots() {
    static auto* t = new MewStatSlot[MEW_CALL_SLOTS];
    return t;
}
inline MewFuncSlot* mew_unimpl_func_slots() {
    static auto* t = new MewFuncSlot[MEW_FUNC_SLOTS];
    return t;
}

// FNV-1a，只用来散列，不参与任何正确性判断。
inline unsigned long long mew_stat_hash(const char* s) {
    unsigned long long h = 1469598103934665603ull;
    for (; *s; ++s) { h ^= (unsigned long long)(unsigned char)*s; h *= 1099511628211ull; }
    return h;
}

// 未命中就占一个空槽；表满直接丢弃——这是判据计数，丢掉这一条比崩掉好。
// 注意：极端并发下同一个名字理论上可能各占一格（两份计数分开显示），合计仍然是对的；
// 主运行是 real_threads=1，这条只是如实记在这里，没有为它加锁的必要。
inline void mew_stat_bump(MewStatSlot* t, size_t slots, const char* name) {
    const unsigned long long h = mew_stat_hash(name);
    for (size_t i = 0; i < slots; ++i) {
        MewStatSlot& s = t[((size_t)h + i) & (slots - 1)];
        const char* cur = s.name.load(std::memory_order_acquire);
        if (cur == nullptr) {
            const char* expect = nullptr;
            if (s.name.compare_exchange_strong(expect, name, std::memory_order_acq_rel)) {
                s.count.fetch_add(1, std::memory_order_relaxed);
                return;
            }
            cur = expect;  // 被抢先写了：可能是同名，也可能是别的名字，下面按内容比
        }
        if (cur == name || std::strcmp(cur, name) == 0) {
            s.count.fetch_add(1, std::memory_order_relaxed);
            return;
        }
    }
}

inline void mew_unimpl_note_api(const char* name) {
    mew_stat_bump(mew_unimpl_api_slots(), MEW_STAT_SLOTS, name);
}
inline void mew_unimpl_note_func(unsigned long long va) {
    if (va == 0) return;
    MewFuncSlot* t = mew_unimpl_func_slots();
    const unsigned long long h = va * 1099511628211ull;
    for (size_t i = 0; i < MEW_FUNC_SLOTS; ++i) {
        MewFuncSlot& s = t[((size_t)(h >> 7) + i) & (MEW_FUNC_SLOTS - 1)];
        unsigned long long cur = s.va.load(std::memory_order_acquire);
        if (cur == 0) {
            unsigned long long expect = 0;
            if (s.va.compare_exchange_strong(expect, va, std::memory_order_acq_rel)) {
                s.count.fetch_add(1, std::memory_order_relaxed);
                return;
            }
            cur = expect;
        }
        if (cur == va) {
            s.count.fetch_add(1, std::memory_order_relaxed);
            return;
        }
    }
}

// ---- v94：dispatch miss 统计表 ----
inline constexpr size_t MEW_MISS_SLOTS = 1024;
inline constexpr size_t MEW_MISS_CALLER_SLOTS = 256;

// 永不析构，且**永不分配**：mew_unimpl_dump 会从 sigaction 的 SIGSEGV/SIGBUS/
// SIGILL/SIGFPE/SIGABRT 处理器里调用，所以它摸到的每张表都不能走「首次调用才
// new」的懒单例——崩在 malloc 里时，最需要的崩溃日志会在 operator new 里死锁。
// 三张表都改为静态零初始化的 inline 变量（进 BSS，加载期就位，无动态分配）：
// MewFuncSlot 的两个成员都是 std::atomic<unsigned long long>，其构造函数是
// constexpr，配套 {0} 默认成员初始化器，因此这里是常量初始化而非动态初始化。
inline MewFuncSlot g_mew_miss_slots[MEW_MISS_SLOTS];
inline MewFuncSlot g_mew_miss_caller_slots[MEW_MISS_CALLER_SLOTS];
inline std::atomic<unsigned long long> g_mew_faked_returns{0};

inline MewFuncSlot* mew_dispatch_miss_slots() { return g_mew_miss_slots; }
inline MewFuncSlot* mew_dispatch_miss_caller_slots() { return g_mew_miss_caller_slots; }
inline std::atomic<unsigned long long>& mew_faked_returns() { return g_mew_faked_returns; }

// 通用计数自增：0 当作空槽标记（guest 里没有 VA=0 的代码/调用者）。
inline void mew_miss_bump(MewFuncSlot* t, size_t slots, unsigned long long va) {
    if (va == 0) va = 1;
    const unsigned long long h = va * 1099511628211ull;
    for (size_t i = 0; i < slots; ++i) {
        MewFuncSlot& s = t[((size_t)(h >> 7) + i) & (slots - 1)];
        unsigned long long cur = s.va.load(std::memory_order_acquire);
        if (cur == 0) {
            unsigned long long expect = 0;
            cur = s.va.compare_exchange_strong(expect, va, std::memory_order_acq_rel) ? va : expect;
        }
        if (cur == va) { s.count.fetch_add(1, std::memory_order_relaxed); return; }
    }
    // 表满直接丢弃：丢掉一条计数比崩掉好
}

inline void mew_note_dispatch_miss(unsigned long long va, unsigned long long caller) {
    mew_miss_bump(mew_dispatch_miss_slots(), MEW_MISS_SLOTS, va);
    mew_miss_bump(mew_dispatch_miss_caller_slots(), MEW_MISS_CALLER_SLOTS, caller);
}

// ---- API 调用计数（判据用）----
// 为什么需要它：垫片**不一定**自己打日志，而 `[api] ->` / `[api] <-` 只在
// dispatch_indirect 走合成地址（0x50000xxxx）时才打；lift 出来的**直接 IAT 调用**
// （`call [__imp_X]` 编译成 `shim_X(ctx)`）一条 `[api]` 行都不会产生。
// 于是历史上用 `grep -c "CreateThread"` 数出来的 0 次，很可能只是「垫片没打日志」，
// 而不是「引擎没调用」——消息循环四 API、CreateThread 的判据都踩在这个坑上。
// 这里对这些「调没调过比返回什么更重要」的 API 做独立计数，退出/收信号时和
// UNIMPL 表一起打出来。
// 退出闸门：ExitProcess 一进来就关掉，worker 之后不再插入（主线程随后打表 + _exit）。
inline std::atomic<bool>& mew_api_counting() {
    static auto* b = new std::atomic<bool>(true);
    return *b;
}
// v21：每线程「最后进入的 shim 名」的钩子。mew_api_hit 在 runtime 头里，
// GuestThread 在 k32 里，方向相反，所以只留一个函数指针，由 k32 注册。
// 调用点放在计数开关之前 —— 计数关掉时也要留下取证信息。
inline void (*g_mew_api_hit_hook)(const char*) = nullptr;

inline void mew_api_hit(const char* name) {
    if (g_mew_api_hit_hook) g_mew_api_hit_hook(name);
    if (!mew_api_counting().load(std::memory_order_relaxed)) return;
    mew_stat_bump(mew_api_call_slots(), MEW_CALL_SLOTS, name);
}

// ---- 打表：async-signal-safe ----
// 不用 fprintf：它会抢 stderr 的 FILE 锁，而 SIGTERM 正好可能打断主线程里的
// fprintf，同线程重入就卡死在那里，表一样打不出来。
//
// 另一条同样致命：write(2) 的原子性只覆盖**单次调用**，不覆盖「一张表」。
// 原来每个 token 各写一次（mew_raw_str/ u64 / pad 全都是一次 write），而
// 600 秒的 timeout dump 与 ExitProcess dump 是**两个线程**在写同一个 stderr，
// 于是 46180109173 那轮被打成字级插队：
//   "SetWindowTextW 1" 和 "2118666" 粘成一行 → SetWindowTextW 118666
//   SleepConditionVariableSRW 出现两行不同值 1 / 2118666
//   glClear 同时是 1 和 2863，ShowWindow 也 2863（串行污染）
// 结论是这种表**单个数字都不可信**。所以改成：
//   1) 全部先拼进静态缓冲区（BSS，不在信号处理器里 malloc），整份只 write 一次；
//   2) 再加独占闸门 mew_dump_taken()，同一进程只让第一个调用者打表。
inline constexpr size_t MEW_DUMP_BUF = 192 * 1024;  // 三张表最坏 ~70 KB，留一倍余量
inline char* mew_raw_buf() {
    static char b[MEW_DUMP_BUF];  // BSS + 常量初始化：信号处理器里也能安全取到
    return b;
}
inline size_t& mew_raw_len() {
    static size_t n = 0;
    return n;
}
inline void mew_raw_flush() {
    size_t n = mew_raw_len();
    mew_raw_len() = 0;
    const char* s = mew_raw_buf();
    while (n > 0) {
        ssize_t w = ::write(2, s, n);
        if (w <= 0) return;  // EINTR/eagain：少打几个字节也不能在这里重试到死
        s += (size_t)w;
        n -= (size_t)w;
    }
}
inline void mew_raw_write(const char* s, size_t n) {
    if (n >= MEW_DUMP_BUF) {  // 理论上不会发生：单 token 不可能超 192 KB
        mew_raw_flush();
        while (n > 0) {
            ssize_t w = ::write(2, s, n);
            if (w <= 0) return;
            s += (size_t)w;
            n -= (size_t)w;
        }
        return;
    }
    if (mew_raw_len() + n > MEW_DUMP_BUF) mew_raw_flush();
    std::memcpy(mew_raw_buf() + mew_raw_len(), s, n);
    mew_raw_len() += n;
}
// 独占闸门：只允许一个线程打表。
// 实测 46180109173 的 SIGTERM 处理器被**两个线程**同时跑（日志里两份 "( timeout )"
// 表互相穿插），所以光有闸门还不够：后到的那一路紧接着就会 _exit(124)，
// 会把还在写表的赢家一起干掉。因此赢家打完置 done，后到的先等 done（上限 2 s）。
// nanosleep 是 POSIX 的 async-signal-safe 函数，在处理器里可以调。
inline std::atomic<bool>& mew_dump_taken() {
    static std::atomic<bool> t{false};  // 常量初始化，无 guard、无 malloc
    return t;
}
inline std::atomic<bool>& mew_dump_done() {
    static std::atomic<bool> t{false};
    return t;
}
inline void mew_raw_str(const char* s) {
    size_t n = 0;
    while (s[n]) ++n;
    mew_raw_write(s, n);
}
inline void mew_raw_u64(unsigned long long v) {
    char b[24];
    int i = 24;
    do { b[--i] = (char)('0' + (int)(v % 10ull)); v /= 10ull; } while (v);
    mew_raw_write(b + i, (size_t)(24 - i));
}
// 0x 前缀 + 左对齐成 digits 位：和原来 %-16llx 的列宽一致，既有 grep 不用改。
inline void mew_raw_hex_pad(unsigned long long v, int digits) {
    char b[18];
    b[0] = '0'; b[1] = 'x';
    int i = 2;
    int ndig = 0;
    bool started = false;
    for (int sh = 60; sh >= 0; sh -= 4) {
        int d = (int)((v >> sh) & 0xfull);
        if (!started && d == 0 && sh != 0) continue;
        started = true;
        b[i++] = (char)(d < 10 ? ('0' + d) : ('a' + d - 10));
        ++ndig;
    }
    mew_raw_write(b, (size_t)i);
    for (int k = ndig; k < digits; ++k) mew_raw_write(" ", 1);
}
inline void mew_raw_pad(const char* s, size_t width) {
    size_t n = 0;
    while (s[n]) ++n;
    mew_raw_write(s, n);
    for (size_t i = n; i < width; ++i) mew_raw_write(" ", 1);
}

// 打三张表：distinct 数 + 总次数 + 前若干项。
// 这个函数会在 SIGTERM 处理器里被调用（timeout 杀掉长跑进程前抢救统计），
// 所以刻意做到「不分配内存、不持锁、不碰 stdio」：不加 vector、不排序，
// 直接按固定数组顺序打，条目数封顶。
// v112：垫片侧的可选扩展 dump（ReadFile ring / SRW 记账）。弱符号：没链接垫片
// 的目标（lifter、gate1 native replay）不受影响。
extern void mew_extra_dump(const char*) __attribute__((weak));

inline void mew_unimpl_dump(const char* why) {
    const char* w = why ? why : "?";

    bool expect = false;
    if (!mew_dump_taken().compare_exchange_strong(expect, true, std::memory_order_acq_rel)) {
        // 已经有人打过表了。两件事必须做对：
        //   a) **绕开共享缓冲区**——赢家可能正在往里填，走 mew_raw_write 会把它的半张表冲出去；
        //   b) **等它写完再返回**——调用方（timeout_handler）紧接着 _exit(124)，
        //      不等的话会在赢家写到一半时把进程杀掉，表就截断了。
        for (int i = 0; i < 400 && !mew_dump_done().load(std::memory_order_acquire); ++i) {
            struct timespec ts;
            ts.tv_sec = 0;
            ts.tv_nsec = 5000000L;  // 5 ms
            ::nanosleep(&ts, nullptr);
        }
        char b[128];
        size_t k = 0;
        const char* a = "\n[DUMP] skipped (already dumped) why=";
        while (*a && k < sizeof(b) - 2) b[k++] = *a++;
        while (w && *w && k < sizeof(b) - 2) b[k++] = *w++;
        b[k++] = '\n';
        (void)::write(2, b, k);
        return;
    }

    MewStatSlot* as = mew_unimpl_api_slots();
    size_t adistinct = 0;
    unsigned long long atotal = 0;
    for (size_t i = 0; i < MEW_STAT_SLOTS; ++i) {
        if (as[i].name.load(std::memory_order_acquire) != nullptr) {
            ++adistinct;
            atotal += as[i].count.load(std::memory_order_relaxed);
        }
    }
    mew_raw_str("\n===== UNIMPL API TABLE (");
    mew_raw_str(w);
    mew_raw_str(") distinct=");
    mew_raw_u64(adistinct);
    mew_raw_str(" total=");
    mew_raw_u64(atotal);
    mew_raw_str(" =====\n");
    size_t printed = 0;
    for (size_t i = 0; i < MEW_STAT_SLOTS; ++i) {
        const char* nm = as[i].name.load(std::memory_order_acquire);
        if (nm == nullptr) continue;
        if (printed >= 20) {
            mew_raw_str("  ... 其余 ");
            mew_raw_u64(adistinct - printed);
            mew_raw_str(" 项略\n");
            break;
        }
        mew_raw_str("  ");
        mew_raw_pad(nm, 52);
        mew_raw_u64(as[i].count.load(std::memory_order_relaxed));
        mew_raw_str("\n");
        ++printed;
    }

    MewFuncSlot* fs = mew_unimpl_func_slots();
    size_t fdistinct = 0;
    unsigned long long ftotal = 0;
    for (size_t i = 0; i < MEW_FUNC_SLOTS; ++i) {
        if (fs[i].va.load(std::memory_order_acquire) != 0) {
            ++fdistinct;
            ftotal += fs[i].count.load(std::memory_order_relaxed);
        }
    }
    mew_raw_str("===== UNIMPL FUNC TABLE (");
    mew_raw_str(w);
    mew_raw_str(") distinct=");
    mew_raw_u64(fdistinct);
    mew_raw_str(" total=");
    mew_raw_u64(ftotal);
    mew_raw_str(" =====\n");
    printed = 0;
    for (size_t i = 0; i < MEW_FUNC_SLOTS; ++i) {
        unsigned long long va = fs[i].va.load(std::memory_order_acquire);
        if (va == 0) continue;
        if (printed >= 10) {
            mew_raw_str("  ... 其余 ");
            mew_raw_u64(fdistinct - printed);
            mew_raw_str(" 项略\n");
            break;
        }
        mew_raw_str("  ");
        mew_raw_hex_pad(va, 16);
        mew_raw_str(" ");
        mew_raw_u64(fs[i].count.load(std::memory_order_relaxed));
        mew_raw_str("\n");
        ++printed;
    }

    // ---- v94：dispatch miss（含 collect 模式伪造返回的累计次数）----
    // 这张表回答的是「这次运行被伪造了多少次调用返回、伪造在哪些 in_fn」。
    // 每次伪造都是 rax=0 + 弹掉返回地址，量级大时它本身就是主污染源。
    // 注意：本函数会从信号处理器里被调用（mew_runner.cpp 的 crash_handler 注册了
    // SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGABRT），所以这一段**绝不能分配堆内存**——
    // 与同一路径上 dump_stats_nolock 的理由完全相同：崩在 malloc 里时再 malloc 会死锁。
    // 因此下面用栈上定长数组维护 top-N，不用 std::vector。
    {
        MewFuncSlot* ms = mew_dispatch_miss_slots();
        size_t mdistinct = 0;
        unsigned long long mtotal = 0;
        struct Mv { unsigned long long cnt, va; };
        Mv top[20];
        size_t tn = 0;
        for (size_t i = 0; i < MEW_MISS_SLOTS; ++i) {
            const unsigned long long va = ms[i].va.load(std::memory_order_acquire);
            if (!va) continue;
            ++mdistinct;
            const unsigned long long c = ms[i].count.load(std::memory_order_relaxed);
            mtotal += c;
            if (tn < 20 || c > top[tn - 1].cnt) {
                size_t p = (tn < 20) ? tn : (size_t)19;
                top[p].cnt = c;
                top[p].va = va;
                if (tn < 20) ++tn;
                while (p > 0 && top[p].cnt > top[p - 1].cnt) {
                    const Mv t = top[p]; top[p] = top[p - 1]; top[p - 1] = t;
                    --p;
                }
            }
        }
        mew_raw_str("===== DISPATCH MISS TABLE (");
        mew_raw_str(w);
        mew_raw_str(") distinct=");
        mew_raw_u64(mdistinct);
        mew_raw_str(" total=");
        mew_raw_u64(mtotal);
        mew_raw_str(" faked_returns=");
        mew_raw_u64(mew_faked_returns().load(std::memory_order_relaxed));
        mew_raw_str(" =====\n");
        auto& dv = dispatch_vas();
        for (size_t i = 0; i < tn; ++i) {
            const unsigned long long va = top[i].va;
            auto it = std::lower_bound(dv.begin(), dv.end(), va);
            const unsigned long long lo = (it == dv.begin()) ? 0 : (unsigned long long)*(it - 1);
            mew_raw_str("  ");
            mew_raw_hex_pad(va, 16);
            mew_raw_str(" hits=");
            mew_raw_u64(top[i].cnt);
            mew_raw_str(" near_lo=");
            mew_raw_hex_pad(lo, 16);
            mew_raw_str(" delta=");
            mew_raw_u64(va - lo);
            mew_raw_str(lo ? "\n" : " (表外)\n");
        }
        if (mdistinct > tn) {
            mew_raw_str("  ... 其余 ");
            mew_raw_u64((unsigned long long)(mdistinct - tn));
            mew_raw_str(" 项略\n");
        }
        MewFuncSlot* mc = mew_dispatch_miss_caller_slots();
        Mv ctop[10];
        size_t cn = 0;
        for (size_t i = 0; i < MEW_MISS_CALLER_SLOTS; ++i) {
            const unsigned long long va = mc[i].va.load(std::memory_order_acquire);
            if (!va) continue;
            const unsigned long long c = mc[i].count.load(std::memory_order_relaxed);
            if (cn < 10 || c > ctop[cn - 1].cnt) {
                size_t p = (cn < 10) ? cn : (size_t)9;
                ctop[p].cnt = c;
                ctop[p].va = va;
                if (cn < 10) ++cn;
                while (p > 0 && ctop[p].cnt > ctop[p - 1].cnt) {
                    const Mv t = ctop[p]; ctop[p] = ctop[p - 1]; ctop[p - 1] = t;
                    --p;
                }
            }
        }
        mew_raw_str("----- DISPATCH MISS BY CALLER -----\n");
        for (size_t i = 0; i < cn; ++i) {
            mew_raw_str("  in_fn=");
            mew_raw_hex_pad(ctop[i].va, 16);
            mew_raw_str(" hits=");
            mew_raw_u64(ctop[i].cnt);
            mew_raw_str("\n");
        }
    }

    // API 调用计数：这张表回答的是「到底调过没有」，不回答「返回了什么」。
    MewStatSlot* cs = mew_api_call_slots();
    size_t cdistinct = 0;
    for (size_t i = 0; i < MEW_CALL_SLOTS; ++i)
        if (cs[i].name.load(std::memory_order_acquire) != nullptr) ++cdistinct;
    mew_raw_str("===== API CALL TABLE (");
    mew_raw_str(w);
    mew_raw_str(") distinct=");
    mew_raw_u64(cdistinct);
    mew_raw_str(" =====\n");
    for (size_t i = 0; i < MEW_CALL_SLOTS; ++i) {
        const char* nm = cs[i].name.load(std::memory_order_acquire);
        if (nm == nullptr) continue;
        mew_raw_str("  ");
        mew_raw_pad(nm, 40);
        mew_raw_u64(cs[i].count.load(std::memory_order_relaxed));
        mew_raw_str("\n");
    }
    mew_raw_flush();  // 整份一次 write(2)，不再逐 token 写
    mew_dump_done().store(true, std::memory_order_release);
    if (mew_extra_dump) mew_extra_dump(w);   // v112：垫片侧 ring / SRW 记账
}

#define UNIMPL_INSN(RIP, MNEM)                                                   \
    do {                                                                         \
        std::fprintf(stderr, "[UNIMPL INSN] rip=0x%llx mnemonic=%s\n",           \
                     (unsigned long long)(RIP), (MNEM));                         \
        if (mew_unimpl_continue()) return;                                       \
        std::abort();                                                            \
    } while (0)

#define UNIMPL_API(NAME)                                                         \
    do {                                                                         \
        mew_unimpl_note_api(NAME);                                               \
        std::fprintf(stderr, "[UNIMPL API] %s\n", (NAME));                       \
        if (mew_unimpl_continue()) { ctx->rax = 0; return; }                     \
        std::abort();                                                            \
    } while (0)

#define UNIMPL_FUNC(VA)                                                          \
    do {                                                                         \
        mew_unimpl_note_func((unsigned long long)(VA));                          \
        std::fprintf(stderr, "[UNIMPL FUNC] va=0x%llx\n",                        \
                     (unsigned long long)(VA));                                  \
        if (mew_unimpl_continue()) return;                                       \
        std::abort();                                                            \
    } while (0)

// 整函数占位：打印缺失的助记符，并保持调用约定平衡。
// 被 call 进来时栈顶是模拟返回地址（call 前由调用方 push），返回前必须弹掉，
// 否则调用方 rsp 偏移 8 字节；被尾跳（jmp）进来时栈顶不是返回地址，不能弹。
inline bool mew_pop_if_retaddr(X64Ctx* c) {
    if (!c) return false;
    if (!guest_mapped(c->rsp, 8)) return false;
    uint64_t v = 0;
    std::memcpy(&v, reinterpret_cast<const void*>((uintptr_t)(c->rsp + c->mem_bias)), 8);
    if (v >= 0x140000000ULL && v < 0x141400000ULL) { c->rsp += 8; return true; }
    return false;
}

#define UNIMPL_FUNC_M(VA, MNEMS)                                                 \
    do {                                                                         \
        mew_unimpl_note_func((unsigned long long)(VA));                          \
        std::fprintf(stderr, "[UNIMPL FUNC] va=0x%llx missing=%s\n",             \
                     (unsigned long long)(VA), (MNEMS));                         \
        if (mew_unimpl_continue()) {                                             \
            mew_pop_if_retaddr(cur_ctx_ptr());                                   \
            return;                                                              \
        }                                                                        \
        std::abort();                                                            \
    } while (0)

// int N（N != 3）：x64 上 int 0x29 = __fastfail，int 0x2c = 断言。
// 旧实现把它当未知占位跳过，导致 CRT 致命路径被静默吞掉、后续空指针崩溃。
inline void mew_dump_guest_str(const char* tag, uint64_t va) {
    if (va < 0x140000000ULL || va >= 0x141400000ULL) return;
    if (!guest_mapped(va, 1)) return;
    const char* p = reinterpret_cast<const char*>((uintptr_t)(va + cur_ctx_ptr()->mem_bias));
    char buf[160];
    size_t n = 0;
    for (; n + 1 < sizeof(buf); ++n) {
        // 逐字节复核：上面只查了首字节是否映射，字符串若紧贴已映射页末尾，
        // 读到下一页未映射处会 SIGSEGV —— 这是在 __fastfail 现场里，崩掉就等于
        // 把真因吞了。诊断代码永远不能自己崩。
        if (!guest_mapped(va + n, 1)) break;
        char c = p[n];
        if (!c) break;
        buf[n] = (c >= 0x20 && c < 0x7f) ? c : '.';
    }
    buf[n] = 0;
    if (n >= 2) std::fprintf(stderr, "    %s=0x%llx \"%s\"\n", tag,
                             (unsigned long long)va, buf);
}

// 读一个 guest 指针指向的 qword；不可映射时打印 n/a
// 读 [va] 得到指针 p，再依次打印 p、[p]、[p+8]、[p+0x10]。
// 用来一次看清「容器 -> 节点头 -> 节点三个字段」这条链（0x140d6a8b4 就是这么走的）。
inline void mew_probe_chain(const char* tag, uint64_t va) {
    if (!va || !guest_mapped(va, 8) || !cur_ctx_ptr()) {
        std::fprintf(stderr, "    %s=0x%llx -> n/a\n", tag, (unsigned long long)va);
        return;
    }
    uint64_t p = 0;
    std::memcpy(&p, reinterpret_cast<void*>(va + cur_ctx_ptr()->mem_bias), 8);
    std::fprintf(stderr, "    %s: ptr=0x%llx\n", tag, (unsigned long long)p);
    if (!p) return;
    for (int i = 0; i < 3; ++i) {
        uint64_t at = p + (uint64_t)i * 8;
        if (!guest_mapped(at, 8)) {
            std::fprintf(stderr, "    %s: [0x%llx] -> n/a\n", tag, (unsigned long long)at);
            continue;
        }
        uint64_t v = 0;
        std::memcpy(&v, reinterpret_cast<void*>(at + cur_ctx_ptr()->mem_bias), 8);
        std::fprintf(stderr, "    %s: [0x%llx] = 0x%016llx\n", tag,
                     (unsigned long long)at, (unsigned long long)v);
    }
}

// 一次打印 [va]、[va+8]、[va+0x10] 三个字段。用于容器全局
// （0x1413bb4e8 是 {begin,tail,end} 三连，三个都 cookie 表示空表，
// 只看第一个 qword 会误判成「装了编码值」）。
inline void mew_probe_triple(const char* tag, uint64_t va) {
    if (!va || !cur_ctx_ptr()) return;
    for (int i = 0; i < 3; ++i) {
        uint64_t at = va + (uint64_t)i * 8;
        if (!guest_mapped(at, 8)) {
            std::fprintf(stderr, "    %s[0x%llx] -> n/a\n", tag, (unsigned long long)at);
            continue;
        }
        uint64_t v = 0;
        std::memcpy(&v, reinterpret_cast<const void*>((uintptr_t)(at + cur_ctx_ptr()->mem_bias)), 8);
        std::fprintf(stderr, "    %s[0x%llx] = 0x%016llx\n", tag,
                     (unsigned long long)at, (unsigned long long)v);
    }
}

inline void mew_probe_qword(const char* tag, uint64_t va) {
    if (!va || !guest_mapped(va, 8) || !cur_ctx_ptr()) {
        std::fprintf(stderr, "    %s=0x%llx -> n/a\n", tag, (unsigned long long)va);
        return;
    }
    uint64_t v = 0;
    std::memcpy(&v, reinterpret_cast<const void*>((uintptr_t)(va + cur_ctx_ptr()->mem_bias)), 8);
    std::fprintf(stderr, "    %s=0x%llx -> 0x%llx\n", tag, (unsigned long long)va,
                 (unsigned long long)v);
}

#define MEW_FASTFAIL(CTX, RIP, CODE)                                             \
    do {                                                                         \
        std::fprintf(stderr, "[FASTFAIL] rip=0x%llx int=0x%x in_fn=0x%llx\n",     \
                     (unsigned long long)(RIP), (unsigned)(CODE),                \
                     (unsigned long long)cur_fn_va());                           \
        std::fprintf(stderr, "    rcx=0x%llx rdx=0x%llx r8=0x%llx r9=0x%llx rsp=0x%llx\n", \
                     (unsigned long long)(CTX)->rcx, (unsigned long long)(CTX)->rdx,     \
                     (unsigned long long)(CTX)->r8, (unsigned long long)(CTX)->r9,       \
                     (unsigned long long)(CTX)->rsp);                            \
        /* 非易失寄存器：abort 路径上它们保存着"是谁判定失败"的对象指针 */       \
        std::fprintf(stderr, "    rdi=0x%llx rsi=0x%llx rbx=0x%llx rbp=0x%llx rax=0x%llx\n", \
                     (unsigned long long)(CTX)->rdi, (unsigned long long)(CTX)->rsi,     \
                     (unsigned long long)(CTX)->rbx, (unsigned long long)(CTX)->rbp,     \
                     (unsigned long long)(CTX)->rax);                            \
        std::fprintf(stderr, "    r12=0x%llx r13=0x%llx r14=0x%llx r15=0x%llx\n", \
                     (unsigned long long)(CTX)->r12, (unsigned long long)(CTX)->r13,     \
                     (unsigned long long)(CTX)->r14, (unsigned long long)(CTX)->r15);    \
        mew_probe_qword("[rsi]", (CTX)->rsi);                                    \
        mew_probe_qword("[rdi+0x88]", (CTX)->rdi + 0x88);                        \
        mew_probe_qword("[rdi+0x90]", (CTX)->rdi + 0x90);                        \
        mew_probe_qword("[rdi+0x3a8]", (CTX)->rdi + 0x3a8);                      \
        mew_probe_qword("[flags 0x1412f2f80]", 0x1412f2f80ULL);                  \
        mew_probe_qword("[rbx]", (CTX)->rbx);                                    \
        mew_dump_guest_str("rcx_str", (CTX)->rcx);                               \
        mew_dump_guest_str("rdx_str", (CTX)->rdx);                               \
        mew_dump_guest_str("r8_str", (CTX)->r8);                                 \
        mew_dump_guest_str("r9_str", (CTX)->r9);                                 \
        for (int _i = 0; _i < 12; ++_i) {                                        \
            uint64_t _a = (CTX)->rsp + (uint64_t)_i * 8;                          \
            if (!guest_mapped(_a, 8)) break;                                      \
            uint64_t _v = 0;                                                      \
            std::memcpy(&_v, reinterpret_cast<const void*>((uintptr_t)(_a + (CTX)->mem_bias)), 8); \
            std::fprintf(stderr, "    [rsp+0x%x]=0x%llx\n", _i * 8, (unsigned long long)_v);       \
            mew_dump_guest_str("  str", _v);                                      \
        }                                                                        \
        call_trace().dump("fastfail");                                           \
        /* v81/路A：fastfail 现场的堆账。走 nolock 版本——这条路在 guest 线程里、       \
           std::_Exit(3) 之前，别的线程可能正持着堆锁；加锁会把自退变成挂死。          \
           打字节不打 MB：池墙现场 end-cursor 只剩 8,896 字节。 */                     \
        g_guest_heap.dump_stats_split("fastfail", mew_now_ms());               \
        g_guest_heap.dump_hist_split("fastfail", mew_now_ms());                \
        /* 真实语义：__fastfail 永不返回。以前在 MEW_UNIMPL_CONTINUE 下 return，   \
           会让 abort 的兜底路径继续跑，产生垃圾指针与十万级 dispatch miss，        \
           日志全是噪声。除非显式要求继续，否则到此终止。 */                       \
        if (mew_unimpl_continue() && std::getenv("MEW_FASTFAIL_CONTINUE")) return; \
        std::fflush(stderr);                                                     \
        std::_Exit(3);                                                           \
    } while (0)

// 由生成的 dispatch_table.cpp 提供
void init_dispatch_table(const char* extra_url = nullptr, void* extra = nullptr);
