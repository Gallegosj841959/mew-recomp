#pragma once
// 固定 Guest 堆池：把所有 guest 可见的堆内存放进一个固定虚拟区间，
// 让 MEW_SAFE_MEM 变成几次整数比较，同时让 Linux / macOS / iOS 三端地址行为一致。
//
// 布局（bias=0，guest 地址即宿主地址）：
//   0x140000000 - 0x142000000   PE 镜像
//   0x200000000 - 0x220000000   本堆池（512 MB，按需提交物理页）
//   0x300000000 - 0x304000000   模拟栈区
//   0x500000000 - 0x500100000   合成 Win32 垫片表
//   0x600000000 - 0x600100000   合成 OpenGL 垫片表（阶段 6）
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <unordered_map>
#include <vector>
#include <algorithm>
#include <sys/mman.h>

struct GuestHeapPool {
    // 基址必须落在 **4GB 以下**。原因：这个 exe 的 CRT 路径里存在把指针截成 32 位的
    // 写法（手工解 0x140d7a31c/calloc 时看到 `8b f0` = mov esi,eax，最后 `mov rax,rsi`
    // 返回）。堆放在 0x200000000（8GB）时，这种截断会直接把指针毁掉，调用方拿到就是
    // 0xc06b57xxx 这类垃圾，最终崩在 `mov [r9],rdx`。Windows 上堆通常也在 4GB 内，
    // 所以把堆挪到 0x10000000（256MB）既安全又符合真实环境。
    static constexpr uint64_t BASE_HINT = 0x10000000ULL;
    // 512MB → 2.5GB → 3.6GB：实测游戏会申请 **1 GiB 的整块**（调用环
    // sub_0x1409da1d0(rcx=0x40000000)），512MB 池直接拒成 NULL，随后那条路径
    // 一路降级到「invalid hash bucket count」C++ 异常 + NULL 间接跳转。
    //
    // **2026-11-29 实测（run 46187160229，gpak 修好后第一轮）**：池子 2.5GB 时
    // cursor 已经涨到 2,399,975,296（2.24GiB），这时游戏连要两次 1 GiB 整块
    // （`alloc(1073741824) refused` ×2），紧接着要 166MB（`alloc(173974272)`）
    // 被拒 → `std::bad_alloc` → 游戏走错误对话框路径 → ExitProcess(3)。
    // 也就是说 2.24GiB + 1GiB = 3.24GiB 的真实需求超过了 2.5GiB 的池子。
    // 把池子抬到 3712MiB：0x10000000 + 0xE8000000 = 0xF8000000，仍在 4GB 以下，
    // 留 128MiB 余量给「指针被截成 32 位」的 CRT 路径。
    // 匿名 mmap 是惰性提交，只有真正写到的页才占物理内存，所以抬虚拟池不费内存。
    static constexpr size_t   POOL_SIZE = 3712ULL * 1024 * 1024;

    uint8_t* base = nullptr;
    size_t   cursor = 0;
    size_t   pool_size = POOL_SIZE;   // 实际拿到的池大小（mmap 失败会逐级缩小）
    // ---- 高地址大块区（可选，默认关）----
    // 4GB 以下的池子装不下「1GiB 整块 × N」：实测 cursor 已 2.24GiB 时还要连要两次 1GiB。
    // 小对象必须留在 4GB 以下（exe 的 CRT 路径里存在把指针截成 32 位的写法），
    // 但 >= LARGE_THRESHOLD 的纯数据缓冲区不走那些路径，可以放到 4GB 之上。
    // 目的：不再受「池子必须整体 < 4GB」的约束。
    uint8_t* hbase = nullptr;
    size_t   hcursor = 0;
    size_t   hpool = 0;
    static constexpr size_t   LARGE_THRESHOLD = 64ULL * 1024 * 1024;   // 64 MiB
    static constexpr uint64_t HIGH_BASE_HINT  = 0x1000000000ULL;       // 64 GiB，与其他区不冲突
    std::mutex mtx;
    // 统计：cursor 是**累计**分配量（bump 不回收），live_bytes 是**当前存活**量。
    // 两者差得远 = 大部分是 free 掉的死区，加回收（size-class free list）就能救；
    // 两者接近 = 游戏真的需要这么多内存，只能靠更大池子/高地址大块区。
    size_t   live_bytes = 0;
    uint64_t n_alloc = 0, n_free = 0;
    // v81/路A 只读观测：把「池是怎么满的」拆成四个可判读的数。
    // n_alloc 已经是「成功分配数」；这里再按低地址池/高地址区拆开，并单独数被拒次数
    // （被拒日志有 20 条硬上限，见 alloc() 里的 `refused++ < 20`，所以日志条数 ≠ 被拒次数）。
    uint64_t n_ok_pool = 0;    // 低地址池（4GB 以下）成功分配
    uint64_t n_ok_high = 0;    // 高地址大块区成功分配
    uint64_t n_refuse  = 0;    // 被拒总次数（不受 20 条日志上限约束）。
                               // **注意：它含 32GB(34359738360) 这类超高区上界的请求**——那些
                               // 请求本来就不可能成功，所以 n_refuse ≠ 「池满次数」，
                               // 判池满要看同一行里的 cursor/live，或 ge64MB_lo 那格。
    // v81/路A 追加：把 live 拆成高区/低池两份，否则 live 是两区之和，看不出低池真实占用。
    // 三个写点必须同步：alloc（高区分支）、grow_in_place（高区分支）、free_block。
    size_t   live_high = 0;    // 高地址区当前存活字节
    uint64_t n_free_high = 0;  // 高地址区释放次数（n_free 仍是两区合计，语义不变）

    // v81/路A：6 档尺寸直方图，按 aligned 归档。最高档必须拆「高区/低池」两格：
    // aligned >= LARGE_THRESHOLD 的块先试高地址区，高区满/关闭时会落回低池，
    // 只记一格会把两区的字节混在一起。其余 5 档 aligned < LARGE_THRESHOLD，
    // 永远只可能落低池，不用分。
    // 因此 ge64MB_lo 这一格另有语义：**它 > 0 就说明高地址区至少满过一次**
    // （某笔 >=64MB 的请求被高区拒、却从低池里拿到了）。
    static int hist_bucket(size_t sz, bool high) {
        if (sz >= LARGE_THRESHOLD) return high ? 5 : 6;
        if (sz <= 64ULL) return 0;
        if (sz <= 1024ULL) return 1;
        if (sz <= 64ULL * 1024ULL) return 2;
        if (sz <= 1024ULL * 1024ULL) return 3;
        return 4;
    }
    static const char* hist_name(int b) {
        switch (b) {
            case 0: return "le64B";
            case 1: return "le1KB";
            case 2: return "le64KB";
            case 3: return "le1MB";
            case 4: return "lt64MB";
            case 5: return "ge64MB_hi";
            default: return "ge64MB_lo";
        }
    }
    uint64_t hist_alloc_bytes[7] = {};   // 累计分配字节（含扩容增量）
    size_t   hist_live_bytes[7]  = {};   // 当前存活字节
    uint64_t hist_live_blocks[7] = {};   // 当前存活块数

    void hist_add(int b, size_t sz) {
        hist_alloc_bytes[b] += sz;
        hist_live_bytes[b] += sz;
        ++hist_live_blocks[b];
    }
    void hist_del(int b, size_t sz) {
        if (hist_live_bytes[b] >= sz) hist_live_bytes[b] -= sz; else hist_live_bytes[b] = 0;
        if (hist_live_blocks[b]) --hist_live_blocks[b];
    }
    // 原地扩容跨档：老档减整块、新档加新尺寸；累计字节只加增量，不重复计。
    void hist_grow(int ob, int nb, size_t oldsz, size_t newsz, size_t delta) {
        hist_alloc_bytes[nb] += delta;
        if (ob == nb) { hist_live_bytes[ob] += delta; return; }
        if (hist_live_bytes[ob] >= oldsz) hist_live_bytes[ob] -= oldsz; else hist_live_bytes[ob] = 0;
        if (hist_live_blocks[ob]) --hist_live_blocks[ob];
        hist_live_bytes[nb] += newsz;
        ++hist_live_blocks[nb];
    }
    std::unordered_map<uint64_t, size_t> alloc_sizes;
    std::unordered_map<uint64_t, size_t> alloc_req;   // 调用方请求的字节数（诊断用）
    std::vector<std::pair<uint64_t, size_t>> live;     // 已分配区间（升序），查重叠

    void init() {
        if (base) return;
        // 大池拿不到就逐级退：CI 上偶尔会遇到地址空间/ulimit 限制，
        // 那时宁可用小池跑（会打印实际大小），也不要 abort 把整轮日志毁掉。
        for (size_t want : {POOL_SIZE, (size_t)(512ULL << 20), (size_t)(256ULL << 20)}) {
            pool_size = want;
            void* q = mmap(reinterpret_cast<void*>(BASE_HINT), want,
                           PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (q != MAP_FAILED) {
                base = static_cast<uint8_t*>(q);
                cursor = 0x1000;
                std::fprintf(stderr, "[heap] pool base=0x%llx size=%zuMB (requested %zuMB)\n",
                             (unsigned long long)(uintptr_t)base, want >> 20, POOL_SIZE >> 20);
                return;
            }
        }
        void* p = reinterpret_cast<void*>(MAP_FAILED);
#ifdef MAP_FIXED_NOREPLACE
        if (p == MAP_FAILED) {
            // 地址被占：退回系统挑选，但依然登记在 alloc_sizes 里，SAFE_MEM 靠 owns() 放行
            p = mmap(nullptr, POOL_SIZE, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        } else if (p != reinterpret_cast<void*>(BASE_HINT)) {
            // 内核没有按提示放置：接受（仍能工作，只是基址不是 0x200000000）
            munmap(p, POOL_SIZE);
            p = mmap(nullptr, POOL_SIZE, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        }
#else
        if (p == MAP_FAILED) {
            p = mmap(nullptr, POOL_SIZE, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        }
#endif
        if (p == MAP_FAILED) {
            std::fprintf(stderr, "[FATAL] GuestHeapPool mmap failed for every size\n");
            std::abort();
        }
        base = static_cast<uint8_t*>(p);
        pool_size = POOL_SIZE;
        cursor = 0x1000;  // 留空首页，防低偏移误碰
        std::fprintf(stderr, "[heap] pool base=0x%llx size=%zuMB\n",
                     (unsigned long long)(uintptr_t)base, (size_t)(pool_size >> 20));
    }

    // 重叠检查是纯**诊断**：live 是升序 vector，insert/erase 都是 O(live)。
    // 实测 live 涨到约 153 万条（24MB）后，每次 alloc/free 都要 memmove 十几 MB，
    // 把资源加载路径拖到 ~3,100 次分配/秒（v28 停摆期实测）。也就是说停摆期那个
    // 「每秒 3,100 条记录」的慢解码，瓶颈是这里，不是 guest 循环本身。
    // 默认关；要复查「请求 size 偏小踩坏邻居」（0x3c8 的 PTD）老问题就设 MEW_HEAP_OVERLAP=1。
    static bool overlap_check() {
        static const bool on = []() {
            const char* e = std::getenv("MEW_HEAP_OVERLAP");
            return e && e[0] && e[0] != '0';
        }();
        return on;
    }

    uint64_t alloc(size_t sz, bool zero_init) {
        std::lock_guard<std::mutex> lk(mtx);
        if (!base) init();
        size_t aligned = (sz + 15ULL) & ~static_cast<size_t>(15ULL);
        if (aligned == 0) aligned = 16;
        // 申请不到就返回 0，**不 abort**：Windows 的 HeapAlloc/VirtualAlloc 语义就是
        // 失败返回 NULL，让 guest 自己走错误路径。实测有 4.76 GiB 的请求
        // （GuestHeapPool OOM need=5114261360），当时直接 abort 把一整轮日志废掉，
        // 而 abort 之前的现场才是我们要看的。
        // 大块优先走高地址区（打开时）：不受 4GB 上限约束
        if (aligned >= LARGE_THRESHOLD) {
            init_high_locked();
            if (hbase && hcursor + aligned <= hpool) {
                uint8_t* hp = hbase + hcursor;
                hcursor += aligned;
                if (zero_init) std::memset(hp, 0, aligned);
                const uint64_t haddr = reinterpret_cast<uint64_t>(hp);
                alloc_sizes[haddr] = aligned;
                alloc_req[haddr] = sz;
                live_bytes += aligned;
                ++n_alloc;
                ++n_ok_high;
                live_high += aligned;
                hist_add(hist_bucket(aligned, true), aligned);
                return haddr;
            }
        }
        if (aligned > pool_size || cursor + aligned > pool_size) {
            ++n_refuse;
            static int refused = 0;
            if (refused++ < 20)
                std::fprintf(stderr,
                             "[heap] alloc(%zu) refused (cursor=%zu pool=%zuMB) -> NULL\n",
                             sz, cursor, (size_t)(pool_size >> 20));
            return 0;
        }
        uint8_t* ptr = base + cursor;
        cursor += aligned;
        if (zero_init) std::memset(ptr, 0, aligned);
        uint64_t addr = reinterpret_cast<uint64_t>(ptr);
        // 不变量：新块不能和任何存活块重叠。重叠说明"请求的 size 是错的"，
        // 后续对这个块的写入会踩烂邻居（实测 0x3c8 的 PTD 只申请到 1 字节）。
        // O(live)，默认不做；MEW_HEAP_OVERLAP=1 时才维护 live 表。
        if (overlap_check()) {
            auto it = std::lower_bound(live.begin(), live.end(), std::make_pair(addr, (size_t)0));
            bool bad = false;
            if (it != live.end() && it->first < addr + aligned) bad = true;
            if (it != live.begin()) {
                auto pv = it - 1;
                if (pv->first + pv->second > addr) bad = true;
            }
            if (bad) {
                static int logged = 0;
                if (logged++ < 20)
                    std::fprintf(stderr,
                                 "[heap] OVERLAP new=0x%llx size=%zu req=%zu conflicts live=%zu\n",
                                 (unsigned long long)addr, aligned, sz, live.size());
            } else {
                live.insert(it, std::make_pair(addr, aligned));
            }
        }
        alloc_sizes[addr] = aligned;
        alloc_req[addr] = sz;
        live_bytes += aligned;
        ++n_alloc;
        ++n_ok_pool;
        hist_add(hist_bucket(aligned, false), aligned);
        return addr;
    }

    bool owns(uint64_t addr) const {
        if (base) {
            uint64_t b = reinterpret_cast<uint64_t>(base);
            if (addr >= b && addr < b + cursor) return true;
        }
        if (hbase) {
            uint64_t h = reinterpret_cast<uint64_t>(hbase);
            if (addr >= h && addr < h + hcursor) return true;
        }
        return false;
    }

    bool contains(uint64_t addr, size_t n) const {
        if (base) {
            uint64_t b = reinterpret_cast<uint64_t>(base);
            if (addr >= b && addr + n <= b + cursor) return true;
        }
        if (hbase) {
            uint64_t h = reinterpret_cast<uint64_t>(hbase);
            if (addr >= h && addr + n <= h + hcursor) return true;
        }
        return false;
    }

    // 惰性打开高地址大块区。MEW_HIGH_ARENA_MB 未设/为 0 = 关闭（默认）。
    void init_high_locked() {
        if (hbase != nullptr || hpool != 0) return;   // 已经试过
        const char* e = std::getenv("MEW_HIGH_ARENA_MB");
        long mb = e ? std::strtol(e, nullptr, 0) : 0;
        if (mb <= 0) { hpool = 1; return; }           // 1 = 「已尝试且关闭」的哨兵
        const size_t want = (size_t)mb * 1024ULL * 1024ULL;
        void* q = mmap(reinterpret_cast<void*>(HIGH_BASE_HINT), want,
                       PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (q == MAP_FAILED) {
            std::fprintf(stderr, "[heap] high arena mmap %ldMB failed -> 关闭\n", mb);
            hpool = 1;
            return;
        }
        hbase = static_cast<uint8_t*>(q);
        hpool = want;
        hcursor = 0x1000;
        std::fprintf(stderr, "[heap] high arena base=0x%llx size=%ldMB (>=%zuMB 的块走这里)\n",
                     (unsigned long long)(uintptr_t)hbase, mb, LARGE_THRESHOLD >> 20);
    }

    size_t size_of(uint64_t addr) {
        std::lock_guard<std::mutex> lk(mtx);
        auto it = alloc_sizes.find(addr);
        return it == alloc_sizes.end() ? 0 : it->second;
    }

    // 调用方当初请求的字节数（HeapSize 用；块的实际物理大小是 size_of）
    size_t requested(uint64_t addr) {
        std::lock_guard<std::mutex> lk(mtx);
        auto it = alloc_req.find(addr);
        return it == alloc_req.end() ? 0 : it->second;
    }

    // 尝试原地扩容：只有「最新一块」才有资格（游标就在它尾巴上）。
    // 成功返回 true；失败不动任何状态，调用方自行决定退化路线。
    bool grow_in_place(uint64_t addr, size_t new_aligned, bool zero_new) {
        std::lock_guard<std::mutex> lk(mtx);
        auto it = alloc_sizes.find(addr);
        if (it == alloc_sizes.end()) return false;
        size_t old = it->second;
        if (new_aligned <= old) return true;                       // 够大，不缩
        // 高地址区的块只在「它就是该区最新一块」时能原地扩
        if (hbase && addr >= reinterpret_cast<uint64_t>(hbase)) {
            if (addr + old != reinterpret_cast<uint64_t>(hbase) + hcursor) return false;
            const size_t hneed = new_aligned - old;
            if (hcursor + hneed > hpool) return false;
            if (zero_new) std::memset(hbase + hcursor, 0, hneed);
            hcursor += hneed;
            live_bytes += hneed;
            live_high += hneed;
            hist_grow(hist_bucket(old, true), hist_bucket(new_aligned, true),
                      old, new_aligned, hneed);
            it->second = new_aligned;
            if (overlap_check())
                for (auto& e : live)
                    if (e.first == addr) { e.second = new_aligned; break; }
            return true;
        }
        if (addr + old != reinterpret_cast<uint64_t>(base) + cursor) return false;  // 不是最新块
        size_t need = new_aligned - old;
        if (cursor + need > pool_size) return false;
        if (zero_new) std::memset(base + cursor, 0, need);
        cursor += need;
        live_bytes += need;
        hist_grow(hist_bucket(old, false), hist_bucket(new_aligned, false),
                  old, new_aligned, need);
        it->second = new_aligned;
        if (overlap_check())
            for (auto& e : live)
                if (e.first == addr) { e.second = new_aligned; break; }
        return true;
    }

    // 原地扩容后修正「请求字节数」，让后续 HeapSize 拿到新值
    void set_requested(uint64_t addr, size_t n) {
        std::lock_guard<std::mutex> lk(mtx);
        if (alloc_sizes.count(addr)) alloc_req[addr] = n;
    }

    // 阶段 5 调试期只从登记表移除，不真正回收：彻底杜绝 use-after-free 与野指针崩。
    void free_block(uint64_t addr) {
        std::lock_guard<std::mutex> lk(mtx);
        auto it = alloc_sizes.find(addr);
        if (it != alloc_sizes.end()) {
            // v81/路A：高区/低池分开记账。判别比 grow_in_place 那条多一个上界
            // （hbase+hpool）：低池偶尔会 mmap 回退到系统选址，只比下界会误判。
            const uint64_t hb = reinterpret_cast<uint64_t>(hbase);
            const bool hi = (hbase && addr >= hb && addr < hb + hpool);
            if (hi) {
                if (live_high >= it->second) live_high -= it->second; else live_high = 0;
                ++n_free_high;
            }
            // 归档用登记表里的 aligned 尺寸（it->second），不是调用方请求值。
            hist_del(hist_bucket(it->second, hi), it->second);
            if (live_bytes >= it->second) live_bytes -= it->second; else live_bytes = 0;
            ++n_free;
            if (overlap_check()) {
                auto r = std::lower_bound(live.begin(), live.end(), std::make_pair(addr, (size_t)0));
                if (r != live.end() && r->first == addr) live.erase(r);
            }
            alloc_req.erase(addr);
            alloc_sizes.erase(it);
        }
    }

    size_t used() const { return cursor; }

    // 退出前一行：把「累积分了多少 / 当前还活着多少」摊开。
    // 这决定下一步是加内存回收还是加池子：live 远小于 cursor -> 回收能救；
    // live 逼近 cursor -> 只能扩容或把大块挪到 4GB 之外。
    void dump_stats(const char* where) {
        std::lock_guard<std::mutex> lk(mtx);
        std::fprintf(stderr,
                     "[heap-stat] %s cursor=%zuMB live=%zuMB allocs=%llu frees=%llu "
                     "pool=%zuMB hcursor=%zuMB hpool=%zuMB\n",
                     where ? where : "?", cursor >> 20, live_bytes >> 20,
                     (unsigned long long)n_alloc, (unsigned long long)n_free,
                     (size_t)(pool_size >> 20), hcursor >> 20, (hpool > 1 ? hpool >> 20 : 0));
    }

    // 诊断用：查「某个块起始地址」对应的分配尺寸（O(1)，拿一次锁）。
    // 返回 false 表示这个地址不是分配起点。给位流探针用：缓冲区指针一定是某个
    // 分配的起点，拿到分配尺寸才可能算出「pos 越界多少字节」。
    bool block_size_of(uint64_t addr, size_t& out) {
        std::lock_guard<std::mutex> lk(mtx);
        auto it = alloc_sizes.find(addr);
        if (it == alloc_sizes.end()) return false;
        out = it->second;
        return true;
    }

    // 信号处理器专用：**不加锁**。超时/崩溃处理器在信号上下文里跑，如果主线程
    // 正好在 alloc() 里持有 mtx，dump_stats() 会把这个 handler 卡死，把「被看门狗
    // 杀掉」变成「整步挂到 job 超时」。这里只做 8 字节对齐的普通读，x86-64 上单条
    // 指令就是原子的，数据可能差一拍，但对「cursor/live 有没有失控增长」足够。
    void dump_stats_nolock(const char* where) const {
        std::fprintf(stderr,
                     "[heap-stat] %s cursor=%zuMB live=%zuMB allocs=%llu frees=%llu "
                     "pool=%zuMB hcursor=%zuMB hpool=%zuMB (nolock)\n",
                     where ? where : "?", cursor >> 20, live_bytes >> 20,
                     (unsigned long long)n_alloc, (unsigned long long)n_free,
                     (size_t)(pool_size >> 20), hcursor >> 20, (hpool > 1 ? hpool >> 20 : 0));
    }

    // v81/路A：__fastfail（`int 0x29`）现场的堆账。
    // 为什么是 nolock：这条路在 guest 线程里、执行 std::_Exit(3) 之前，别的线程可能
    // 正持着 mtx（alloc 里持锁 memset 大块），加锁就把「rc=3 自退」变成「整步挂到
    // job 超时」。为什么单开一个函数：mew_runner 的 timeout/crash 两条路已经在用
    // dump_stats_nolock(where)，那两行输出要保持逐字不变（跨轮对比基线），不能动。
    // 为什么打字节而不是 MB：池墙现场 `end-cursor` 只剩 8,896 字节，MB 会被舍成 0。
    void dump_stats_split(const char* where, unsigned long long t_ms) const {
        std::fprintf(stderr,
                     "[heap-stat] %s t=%llums cursor=%zu live=%zu live_low=%zu "
                     "live_high=%zu n_alloc=%llu n_free=%llu n_free_high=%llu ok_pool=%llu "
                     "ok_high=%llu refuse=%llu liveblk=%zu pool=%zu hcursor=%zu hpool=%zu "
                     "(nolock)\n",
                     where, t_ms, cursor, live_bytes,
                     (live_bytes >= live_high ? live_bytes - live_high : (size_t)0),
                     live_high, (unsigned long long)n_alloc, (unsigned long long)n_free,
                     (unsigned long long)n_free_high, (unsigned long long)n_ok_pool,
                     (unsigned long long)n_ok_high, (unsigned long long)n_refuse,
                     alloc_sizes.size(), pool_size, hcursor, (hpool > 1 ? hpool : (size_t)0));
    }

    // v81/路A：尺寸直方图，同样 nolock（理由同上）。
    void dump_hist_split(const char* where, unsigned long long t_ms) const {
        std::fprintf(stderr,
                     "[heap-hist] %s t=%llums bucket alloc_bytes live_bytes live_blocks\n",
                     where, t_ms);
        for (int i = 0; i < 7; ++i)
            std::fprintf(stderr, "[heap-hist]   %-10s %llu %zu %llu\n", hist_name(i),
                         (unsigned long long)hist_alloc_bytes[i], hist_live_bytes[i],
                         (unsigned long long)hist_live_blocks[i]);
    }
};

inline GuestHeapPool g_guest_heap;
