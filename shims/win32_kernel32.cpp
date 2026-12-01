// 阶段 5 P0：KERNEL32 启动链与文件 I/O 垫片（Linux/macOS 宿主）
// 约定：所有指针参数是 guest 地址，转宿主指针用 guest_ptr_from_ctx（加到 mem_bias）
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <ctime>
#include <string>
#include <vector>
#include <mutex>
#include <atomic>   // v103：[dispatch] 的三个垫片侧计数（显式引入，不依赖 <mutex> 的传递包含）
#include <condition_variable>
#include <chrono>
#include <unordered_set>
#include <unordered_map>
#include <malloc.h>
#include <dirent.h>
#include <cctype>
#include <pthread.h>
#include <sched.h>      // sched_yield()：SleepConditionVariableSRW 释放 SRW 后让一下 CPU
#include <algorithm>  // std::upper_bound：cvbt 用 dispatch 表校验栈候选
#include <sys/mman.h>
#include <sys/stat.h>
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#include <sys/syscall.h>   // v116：syscall(SYS_gettid) 取宿主线程号，读 /proc 算每线程 CPU
#include <dlfcn.h>      // v97：一次性探测宿主 libGL 是否存在（不把宿主指针交给 guest）

#include "x64_runtime.h"
#include "win32_common.h"
#include "seh_x64.h"

// ---- 前向声明：动态加载表可能在定义之前引用 ----
// wglGetProcAddress 要用；**必须放在全局作用域**——放进匿名命名空间会与
// 文件后段的定义构成两个候选，gcc 报 "call of overloaded ... is ambiguous"。
uint64_t shim_KERNEL32_LookupSynthetic(const char* name);
bool fake_gl_on();   // GL 对象模型桩的开关（定义在 kApis 之前）
void shim_KERNEL32_FlsAlloc(X64Ctx*);
void shim_KERNEL32_FlsFree(X64Ctx*);
void shim_KERNEL32_FlsGetValue(X64Ctx*);
void shim_KERNEL32_FlsSetValue(X64Ctx*);
void shim_KERNEL32_RtlCaptureContext(X64Ctx*);
void shim_KERNEL32_RtlLookupFunctionEntry(X64Ctx*);
void shim_KERNEL32_RtlVirtualUnwind(X64Ctx*);
void shim_KERNEL32_RtlPcToFileHeader(X64Ctx*);
void shim_KERNEL32_OutputDebugStringA(X64Ctx*);
void shim_KERNEL32_GetCommandLineA(X64Ctx*);
void shim_KERNEL32_GetCommandLineW(X64Ctx*);
void shim_SHELL32_CommandLineToArgvW(X64Ctx*);
void shim_KERNEL32_GetEnvironmentStringsW(X64Ctx*);
void shim_KERNEL32_GetStartupInfoW(X64Ctx*);
void shim_KERNEL32_EncodePointer(X64Ctx*);
void shim_KERNEL32_DecodePointer(X64Ctx*);
void shim_KERNEL32_AppPolicyGetProcessTerminationMethod(X64Ctx*);
void shim_KERNEL32_IsProcessorFeaturePresent(X64Ctx*);
void shim_KERNEL32_GetStdHandle(X64Ctx*);
void shim_KERNEL32_GetFileType(X64Ctx*);
// ---- 动态加载表引用的全部垫片前向声明 ----
void shim_KERNEL32_AppPolicyGetProcessTerminationMethod(X64Ctx*);
void shim_KERNEL32_CloseHandle(X64Ctx*);
void shim_KERNEL32_CreateEventW(X64Ctx*);
void shim_KERNEL32_CreateFileW(X64Ctx*);
void shim_KERNEL32_CreateFileA(X64Ctx*);
void shim_KERNEL32_FindFirstFileExW(X64Ctx*);
// FindFirstFileExW（定义在 455 行附近）要转调 FindFirstFileW，而后者定义在 1100 多行，
// 所以这里必须先声明 —— 否则 -fsyntax-only 会报 was not declared in this scope
// （踩过一次：只有 kApis 表那处（2400 多行）的声明，455 行的函数体看不到）。
void shim_KERNEL32_FindFirstFileW(X64Ctx*);
void shim_KERNEL32_GetFileAttributesExW(X64Ctx*);
void shim_KERNEL32_CreateThread(X64Ctx*);
// v99：三个前置声明（定义在 kApis 表之后的 CV 取证块里；不前置会在 1818/2825 报未声明）
void dump_threads_once(const char* why);
uint64_t g_cv_wake_total_snapshot();
// steam_api64 三个（定义在文件末尾的强符号，覆盖 shims_auto.cpp 的弱占位）
void shim_STEAM_API64_SteamAPI_RestartAppIfNecessary(X64Ctx*);
void shim_STEAM_API64_SteamInternal_SteamAPI_Init(X64Ctx*);
void shim_STEAM_API64_SteamInternal_ContextInit(X64Ctx*);
void shim_KERNEL32_DecodePointer(X64Ctx*);
void shim_KERNEL32_DeleteCriticalSection(X64Ctx*);
void shim_KERNEL32_SleepConditionVariableCS(X64Ctx*);
void shim_KERNEL32_EncodePointer(X64Ctx*);
void shim_KERNEL32_EnterCriticalSection(X64Ctx*);
void shim_KERNEL32_ExitProcess(X64Ctx*);
void shim_KERNEL32_FlsAlloc(X64Ctx*);
void shim_KERNEL32_FlsFree(X64Ctx*);
void shim_KERNEL32_FlsGetValue(X64Ctx*);
void shim_KERNEL32_FlsSetValue(X64Ctx*);
void shim_KERNEL32_FlushFileBuffers(X64Ctx*);
void shim_KERNEL32_GetACP(X64Ctx*);
void shim_KERNEL32_GetCPInfo(X64Ctx*);
void shim_KERNEL32_GetCommandLineA(X64Ctx*);
void shim_KERNEL32_GetCommandLineW(X64Ctx*);
void shim_KERNEL32_GetCurrentProcess(X64Ctx*);
void shim_KERNEL32_GetCurrentProcessId(X64Ctx*);
void shim_KERNEL32_GetCurrentThread(X64Ctx*);
void shim_KERNEL32_GetCurrentThreadId(X64Ctx*);
void shim_KERNEL32_GetEnvironmentStringsW(X64Ctx*);
void shim_KERNEL32_GetFileAttributesW(X64Ctx*);
void shim_KERNEL32_GetFileSize(X64Ctx*);
void shim_KERNEL32_GetFileSizeEx(X64Ctx*);
void shim_KERNEL32_GetFileType(X64Ctx*);
void shim_KERNEL32_GetLastError(X64Ctx*);
void shim_KERNEL32_GetModuleFileNameW(X64Ctx*);
void shim_KERNEL32_GetModuleHandleA(X64Ctx*);
void shim_KERNEL32_GetModuleHandleExW(X64Ctx*);
void shim_KERNEL32_GetModuleHandleExA(X64Ctx*);
void shim_KERNEL32_GetModuleHandleW(X64Ctx*);
void shim_KERNEL32_GetOEMCP(X64Ctx*);
void shim_KERNEL32_GetProcessHeap(X64Ctx*);
void shim_KERNEL32_GetStartupInfoW(X64Ctx*);
void shim_KERNEL32_GetStdHandle(X64Ctx*);
void shim_KERNEL32_GetStringTypeW(X64Ctx*);
void shim_KERNEL32_GetSystemInfo(X64Ctx*);
void shim_KERNEL32_GetSystemTimeAsFileTime(X64Ctx*);
void shim_KERNEL32_GetSystemTimePreciseAsFileTime(X64Ctx*);
void shim_KERNEL32_GetTickCount(X64Ctx*);
void shim_KERNEL32_GetTickCount64(X64Ctx*);
void shim_KERNEL32_HeapAlloc(X64Ctx*);
void shim_KERNEL32_HeapFree(X64Ctx*);
void shim_KERNEL32_InitializeCriticalSectionAndSpinCount(X64Ctx*);
void shim_KERNEL32_InitializeSListHead(X64Ctx*);
void shim_KERNEL32_IsDebuggerPresent(X64Ctx*);
void shim_KERNEL32_IsProcessorFeaturePresent(X64Ctx*);
void shim_KERNEL32_IsValidCodePage(X64Ctx*);
void shim_KERNEL32_IsValidLocale(X64Ctx*);
void shim_KERNEL32_LCMapStringW(X64Ctx*);
void shim_KERNEL32_LeaveCriticalSection(X64Ctx*);
void shim_KERNEL32_MultiByteToWideChar(X64Ctx*);
void shim_KERNEL32_OutputDebugStringA(X64Ctx*);
void shim_KERNEL32_OutputDebugStringW(X64Ctx*);
void shim_KERNEL32_QueryPerformanceCounter(X64Ctx*);
void shim_KERNEL32_QueryPerformanceFrequency(X64Ctx*);
void shim_KERNEL32_RaiseException(X64Ctx*);
void shim_KERNEL32_ReadFile(X64Ctx*);
void shim_KERNEL32_ResetEvent(X64Ctx*);
void shim_KERNEL32_RtlCaptureContext(X64Ctx*);
void shim_KERNEL32_RtlLookupFunctionEntry(X64Ctx*);
void shim_KERNEL32_RtlPcToFileHeader(X64Ctx*);
void shim_KERNEL32_RtlUnwind(X64Ctx*);
void shim_KERNEL32_RtlVirtualUnwind(X64Ctx*);
void shim_KERNEL32_SetEndOfFile(X64Ctx*);
void shim_KERNEL32_SetEvent(X64Ctx*);
void shim_KERNEL32_SetFilePointerEx(X64Ctx*);
void shim_KERNEL32_SetLastError(X64Ctx*);
void shim_KERNEL32_SetThreadPriority(X64Ctx*);
void shim_KERNEL32_SetUnhandledExceptionFilter(X64Ctx*);
void shim_KERNEL32_Sleep(X64Ctx*);
void shim_KERNEL32_SwitchToThread(X64Ctx*);
void shim_KERNEL32_TlsAlloc(X64Ctx*);
void shim_KERNEL32_TlsFree(X64Ctx*);
void shim_KERNEL32_TlsGetValue(X64Ctx*);
void shim_KERNEL32_TlsSetValue(X64Ctx*);
void shim_KERNEL32_TryEnterCriticalSection(X64Ctx*);
void shim_KERNEL32_UnhandledExceptionFilter(X64Ctx*);
void shim_KERNEL32_VirtualAlloc(X64Ctx*);
void shim_KERNEL32_VirtualFree(X64Ctx*);
void shim_KERNEL32_VirtualProtect(X64Ctx*);
void shim_KERNEL32_WaitForMultipleObjects(X64Ctx*);
void shim_KERNEL32_WaitForSingleObject(X64Ctx*);
void shim_KERNEL32_WideCharToMultiByte(X64Ctx*);
void shim_KERNEL32_WriteFile(X64Ctx*);



namespace {
thread_local uint64_t g_tls[1024];
bool g_tls_used[1024] = {false};
std::mutex g_tls_mu;

// Win32 的「最后一次错误」。为什么必须有：以前 GetLastError 恒返回 0，
// 于是 MSVC 把**任何** Win32 失败都翻译成 error_code(0, system_category())；
// 而 FormatMessageW(0) 在真机上拿不到消息 → MSVC 的 _Winerror_message 返回
// "unknown error"（小写、无数字）。这正是 run 46088817207 里那条
//   [cxx-eh] #2 filesystem_error what="create_directories: unknown error"
// 里一个错误码都看不到的原因，也让它看起来像"没有错误码"的怪现象。
// 现在由各垫片在失败时写入，GetLastError 如实返回。
thread_local uint32_t g_last_error = 0;
inline void mew_set_last_error(uint32_t e) { g_last_error = e; }
FILE* g_stdout_file = nullptr;

// ---- 句柄查询快路径（第二处热锁） ----
// ReadFile 每次调用都要 file_from_handle -> HandleTable::get -> lock_guard(mu_)。
// 真包加载是 246,117 次读、8 个 load 线程并发，这把锁和 g_gpak_mu 一起把
// 并行读串行化（实测 600 秒只走完 1.008 GB = 1.68 MB/s，本地磁盘不可能这么慢）。
// 用 thread_local 缓存 (handle, FILE*) 对：命中就完全不进锁，不进 unordered_map。
// CloseHandle 会递增 epoch，让**所有**线程的缓存同时失效——不然句柄值被复用后
// 会拿到已 fclose 的 FILE*，变成 use-after-free。
uint64_t g_handle_epoch = 0;   // 一律用 __atomic_* 访问

FILE* file_from_handle(uint64_t h) {
    static thread_local uint64_t tl_ep = 0, tl_h = 0;
    static thread_local FILE* tl_f = nullptr;
    const uint64_t ep = __atomic_load_n(&g_handle_epoch, __ATOMIC_RELAXED);
    if (ep == tl_ep && h == tl_h) return tl_f;
    FILE* f = (FILE*)(uintptr_t)HandleTable::instance().get(h);
    // **只缓存命中结果，绝不缓存 nullptr**：GetStdHandle 用 set() 把 0x1000/0x1001/
    // 0x1002 绑到宿主 stream，若某线程在 set() 之前查过一次，缓存住 nullptr 就会让
    // 它**永久**看不到 stdout/stderr（guest 自己的输出会被静默吞掉，正好是我们最缺
    // 的观测数据）。不缓存 miss 就没有这个风险，代价只是 miss 时多走一次锁。
    if (f) { tl_ep = ep; tl_h = h; tl_f = f; }
    return f;
}
// 句柄表任何变更都要让所有线程的缓存失效（句柄值复用 = use-after-free）
inline void handle_table_bump() { __atomic_add_fetch(&g_handle_epoch, 1ULL, __ATOMIC_RELAXED); }

// [glmiss] 去重名单。**上限只限制打印，不限制计数**：旧写法 `miss.size() < 400`
// 同时卡住了记录，于是日志里的"缺失数"永远停在 400，真实数量反而不可知
// （run 46176912115 正好打满 400，实际只会更多）。现在永远插入，只在退出时报总数。
std::mutex& glmiss_mu() { static std::mutex m; return m; }
std::vector<std::string>& glmiss_names() { static std::vector<std::string> v; return v; }
size_t glmiss_count() {
    std::lock_guard<std::mutex> lk(glmiss_mu());
    return glmiss_names().size();
}

// Windows 路径 -> 宿主路径：去盘符、反斜杠转斜杠、统一挂到 MEW_DATA_DIR 下
std::string host_path_from_guest(X64Ctx* c, uint64_t wpath) {
    std::string s = guest_wstr(c, wpath);
    for (char& ch : s) if (ch == '\\') ch = '/';
    if (s.size() >= 2 && s[1] == ':') s = s.substr(2);          // "C:/x" -> "/x"
    while (!s.empty() && s[0] == '/') s.erase(s.begin());       // 去掉前导斜杠
    const char* root = std::getenv("MEW_DATA_DIR");
    std::string base = (root && *root) ? std::string(root) : std::string(".");
    if (!s.empty() && s[0] == '.') { size_t k = 0; while (k < s.size() && (s[k] == '.' || s[k] == '/')) ++k; s = s.substr(k); }
    return base + "/" + s;
}

// 大小写不敏感地找文件（Linux 上 Windows 路径经常大小写不符）
std::string find_case_insensitive(const std::string& path) {
    FILE* f = std::fopen(path.c_str(), "rb");
    if (f) { std::fclose(f); return path; }
    // 逐级目录匹配（最多 8 层）
    std::vector<std::string> parts;
    {
        std::string cur;
        for (char ch : path) { if (ch == '/') { if (!cur.empty()) parts.push_back(cur); cur.clear(); } else cur.push_back(ch); }
        if (!cur.empty()) parts.push_back(cur);
    }
    std::string acc = path.rfind('/', 0) == 0 ? "/" : "";
    for (size_t i = 0; i < parts.size(); ++i) {
        std::string want = parts[i];
        bool last = (i + 1 == parts.size());
        std::string cand = acc + (acc.empty() || acc.back() == '/' ? "" : "/") + want;
        if (last) {
            FILE* g = std::fopen(cand.c_str(), "rb");
            if (g) { std::fclose(g); return cand; }
        } else {
            // 目录：用 opendir 找大小写匹配项
            DIR* d = opendir(cand.empty() ? "." : cand.c_str());
            if (!d) {
                DIR* d2 = opendir(acc.empty() ? "." : acc.c_str());
                if (d2) {
                    std::string low = want; for (char& ch : low) ch = (char)std::tolower((unsigned char)ch);
                    struct dirent* de;
                    while ((de = readdir(d2))) {
                        std::string nm = de->d_name, nl = nm;
                        for (char& ch : nl) ch = (char)std::tolower((unsigned char)ch);
                        if (nl == low) { want = nm; break; }
                    }
                    closedir(d2);
                }
            } else closedir(d);
            cand = acc + (acc.empty() || acc.back() == '/' ? "" : "/") + want;
        }
        acc = cand;
    }
    return path;
}

std::mutex g_gpak_mu;
std::unordered_map<uint64_t, bool> g_gpak_handles;
void maybe_probe_gpak(FILE* f, uint64_t handle, const std::string& path) {
    if (path.find("gpak") == std::string::npos) return;
    // ===================== 真包格式：目录部分已定案，数据区排布未定案 =====================
    // 已定案（用公开 Range 把整份目录拉下来解完）：
    //   目录 = `{u32 A, u16 名字长度, 名字}` 重复，**开头没有条目数**，名字按字典序。
    //          19979 条，正好占 **824,689** 字节。
    //   A = 每条的大小：sum(A) = 5,133,800,649，数据区 = 5,134,616,316 - 824,689 =
    //          5,133,791,627，只差 9,022（0.00018%）——这个吻合度不可能是巧合。
    //   末尾没有尾部表：文件最后 8 字节 `49 45 4e 44 ae 42 60 82` 是最后一张 PNG 的 IEND。
    // 已作废：以前那句「u32 条目数 = 19979」。那个 19979 只是 entry[0] 的 A；
    //   按「count + {namelen,name}」读法在 entry[1] 就散架（读出来是二进制）。
    // 还没定案（别照着写解析器）：数据区内部的排布。824,689 处是 `c9 2a 00 00` + 一段
    //   .gon 正文（"SetName CombatSFX..."），但正文一直延续到 844,672 仍没结束，
    //   所以「数据区 = 按目录顺序紧接排列、偏移隐式累加」这条**不成立**；
    //   按 `{u32 len, payload}` 解也在第二条（len=539768110）崩掉。
    //   反正这份包是游戏自己解析的，我们只要把 ReadFile / SetFilePointerEx 按它要的
    //   偏移和长度精确服侍好；`[gpak-io]` 打出来的 off/want/got 就是唯一真凭据。
    static const size_t kCap = 1u << 21;   // 2 MB，目录实测 824 KB，留足余量
    static unsigned char* buf = nullptr;
    if (!buf) buf = (unsigned char*)std::malloc(kCap);
    if (!buf) return;
    const long cur = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    const size_t got = std::fread(buf, 1, kCap, f);
    std::fseek(f, cur, SEEK_SET);

    if (got >= 4 && std::memcmp(buf, "GPAK", 4) == 0) {
        std::fprintf(stderr, "[STAGE5 PASS] opened %s head=", path.c_str());
        for (size_t i = 0; i < 16 && i < got; ++i) std::fprintf(stderr, "%02x", buf[i]);
        std::fprintf(stderr, "\n");
    } else {
        std::fprintf(stderr, "[STAGE5] opened %s head(%zu)=", path.c_str(), got);
        for (size_t i = 0; i < 16 && i < got; ++i) std::fprintf(stderr, "%02x", buf[i]);
        std::fprintf(stderr, "\n");
        // 逐条解：`{u32 大小, u16 名字长度, 名字}`。名字不是可打印 ASCII 就停（说明到底了）。
        size_t p = 0, nent = 0;
        unsigned long long sum_sz = 0;
        for (;;) {
            if (p + 6 > got) break;
            const uint32_t a = (uint32_t)buf[p] | ((uint32_t)buf[p + 1] << 8) |
                               ((uint32_t)buf[p + 2] << 16) | ((uint32_t)buf[p + 3] << 24);
            const uint32_t n = (uint32_t)buf[p + 4] | ((uint32_t)buf[p + 5] << 8);
            if (n == 0 || n > 300) break;
            if (p + 6 + (size_t)n > got) break;
            bool printable = true;
            for (uint32_t i = 0; i < n; ++i) {
                const unsigned char ch = buf[p + 6 + i];
                if (ch < 32 || ch > 126) { printable = false; break; }
            }
            if (!printable) break;
            if (nent < 3) {
                std::fprintf(stderr, "[STAGE5] index[%zu] size=%u n=%u name=\"", nent, (unsigned)a, (unsigned)n);
                std::fwrite(buf + p + 6, 1, n, stderr);
                std::fprintf(stderr, "\"\n");
            }
            sum_sz += a;
            ++nent;
            p += 6 + (size_t)n;
        }
        // 汇总一行：entries/bytes 说明目录解对了没有，slack = sum(A) - 数据区，
        // 真包实测 9,022（0.00018%）。data_start 只当「数据区从哪开始」的参考，
        // **不要**当成隐式偏移的基准（数据区排布还没定案，见上面的注释）。
        long long fsz = 0;
        {
            struct stat st;
            if (::fstat(::fileno(f), &st) == 0) fsz = (long long)st.st_size;
        }
        const long long data_area = fsz > 0 ? (fsz - (long long)p) : 0;
        std::fprintf(stderr,
                     "[STAGE5] index entries=%zu bytes=%zu data_start=%zu sum_size=%llu "
                     "file_size=%lld data_area=%lld slack=%lld\n",
                     nent, p, p, sum_sz, fsz, data_area,
                     data_area > 0 ? (long long)sum_sz - data_area : 0);
    }
    std::lock_guard<std::mutex> lk(g_gpak_mu);
    g_gpak_handles[handle] = true;
}
// 判断某个句柄是不是 gpak：给 ReadFile / SetFilePointerEx / GetFileSizeEx 用。
// 只对 gpak 打日志，避免普通文件的 IO 把日志刷爆（上一轮 5 GB 的教训）。
// 热路径快照：ReadFile 是全程最热的垫片（一次加载 246,117 次），而
// is_gpak_handle 每次都去抢 g_gpak_mu —— 8 个 load 线程一起跑时，
// 这把锁把并行读串行化，是「5.13 GB 只读完 1.0 GB」的嫌疑之一。
// gpak 句柄只在 open/close 时变化，用一个原子快照让命中的绝大多数调用
// 不进锁；不命中再走原来的加锁查找，语义完全不变。
uint64_t g_gpak_h_fast = 0;   // 0 表示无快照；一律用 __atomic_* 访问

bool is_gpak_handle(uint64_t handle) {
    if (__atomic_load_n(&g_gpak_h_fast, __ATOMIC_RELAXED) == handle) return true;
    std::lock_guard<std::mutex> lk(g_gpak_mu);
    auto it = g_gpak_handles.find(handle);
    const bool ok = it != g_gpak_handles.end() && it->second;
    if (ok) __atomic_store_n(&g_gpak_h_fast, handle, __ATOMIC_RELAXED);
    return ok;
}
// 句柄关掉时清掉「gpak」标记：否则下一个 fopen 分到同一个句柄值，我们会把
// 普通文件的 IO 误判成 gpak IO（日志污染，直接带偏判据）。
void forget_gpak_handle(uint64_t handle) {
    // 快照可能正指向这个句柄，必须先作废，否则句柄值被复用后会把普通文件
    // 的 IO 误判成 gpak IO。
    if (__atomic_load_n(&g_gpak_h_fast, __ATOMIC_RELAXED) == handle)
        __atomic_store_n(&g_gpak_h_fast, 0ULL, __ATOMIC_RELAXED);
    std::lock_guard<std::mutex> lk(g_gpak_mu);
    g_gpak_handles.erase(handle);
}
}  // namespace

// ---------------- 内存 ----------------
// VirtualAlloc/VirtualFree 同理：只 munmap 自己映射过的区间。
// 若 guest 拿 malloc 出来的地址调 VirtualFree，munmap 会把 glibc 堆整块抹掉，
// 之后任何 free 都会崩，现场极难定位。
std::mutex g_virt_mu;
std::unordered_map<void*, size_t> g_virt_ranges;

namespace {
// VirtualAlloc 是唯一**完全不打印**的堆入口：run 46187160229 里两次
// alloc(1073741824) 被拒，但 HeapAlloc / HeapReAlloc 都没有对应记录，
// 所以「谁要 1 GiB」一直是隐形的。这里补齐：大块打调用环、退出时报总量，
// 并且把 lpAddress 也记下来 —— 非零就说明 guest 在 reserve/commit 复用同一段
// 地址，而我们现在对 commit 又发了一块新的，等于把占用翻倍。
uint64_t g_valloc_calls = 0;
uint64_t g_valloc_bytes = 0;
uint64_t g_valloc_hinted = 0;
uint64_t g_valloc_big = 0;
}  // namespace

void shim_KERNEL32_VirtualAlloc(X64Ctx* c) {
    const uint64_t want_addr = arg0(c);
    const uint64_t size = arg1(c);
    const uint32_t flags = (uint32_t)arg2(c);
    const uint32_t prot = (uint32_t)arg3(c);
    const size_t need = size ? (size_t)size : 0x1000;
    const bool big = size >= (64ULL << 20);
    // 用 __atomic 内建而不是 std::atomic：这个 TU 里没有 <atomic>，且 VirtualAlloc
    // 会被多个 guest 线程调用，普通 ++ 丢更新会让 [valloc-stat] 的数字偏小。
    const uint64_t nth = __atomic_add_fetch(&g_valloc_calls, 1ULL, __ATOMIC_RELAXED);
    __atomic_add_fetch(&g_valloc_bytes, (uint64_t)need, __ATOMIC_RELAXED);
    if (want_addr) __atomic_add_fetch(&g_valloc_hinted, 1ULL, __ATOMIC_RELAXED);
    if (big) {
        __atomic_add_fetch(&g_valloc_big, 1ULL, __ATOMIC_RELAXED);
        call_trace().dump("valloc big");
    }
    // 同样走固定堆池（匿名 mmap 天然零页，等价于 MEM_COMMIT 语义）
    uint64_t g = g_guest_heap.alloc(need, true);
    if (big || want_addr || !g || nth <= 8 || (nth % 100000) == 0)
        std::fprintf(stderr,
                     "[valloc] lpaddr=0x%llx size=%llu flags=0x%x prot=0x%x -> 0x%llx caller=0x%llx%s [n=%llu]\n",
                     (unsigned long long)want_addr, (unsigned long long)size,
                     flags, prot, (unsigned long long)g,
                     (unsigned long long)cur_fn_va(),
                     g ? "" : " (NULL: refused)", (unsigned long long)nth);
    ret0(c, g);
}

void shim_KERNEL32_VirtualFree(X64Ctx* c) {
    uint64_t a = arg0(c);
    if (!a) { ret0(c, 1); return; }
    if (g_guest_heap.owns(a)) {
        g_guest_heap.free_block(a);
        ret0(c, 1);
    } else {
        std::fprintf(stderr, "[shim] VirtualFree(0x%llx) ignored: outside guest heap pool\n",
                     (unsigned long long)a);
        ret0(c, 0);
    }
}

void shim_KERNEL32_VirtualProtect(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_KERNEL32_GetProcessHeap(X64Ctx* c) { ret0(c, 1); }

// 自己分配的块登记表：guest 只会释放它拿到的块，但被转译的 CRT 在异常路径上
// 可能释放「不是我们 malloc 出来的地址」或重复释放，直接 free() 会让 glibc 段错误
// （实测崩溃点：__libc_free ← shim_KERNEL32_HeapFree ← sub_140d6d140）。
std::mutex g_heap_mu;
std::unordered_set<void*> g_heap_blocks;


// ---------------- [alloc] 分配点直方图 ----------------
// 来由：把 CV 等待当毫秒时钟换算后（v60b），停摆期间 HeapAlloc 仍在 **2,650 个/秒**：
// 6,024,904 次分配 / 3,719,619 次释放，净增 2.3M 个活对象、live 4.49 GB，
// 而 game_intro.swf 只有 35 MB 且已读到 98.6%。分配本身成了热点，可 [shim] 那行
// 只能看到 caller=0x140d6d1f8（中间那层包装），看不到**是谁在要**。
// 这里在 HeapAlloc 里按 guest 返回地址（栈顶那个 return address）分桶，
// 每 60 秒打 top 8 + 这一段的分配总数。MEW_ALLOC_HB=1 才开，默认关。
struct MewAllocBucket { uint64_t key, cnt; };
static void mew_alloc_hb_tick(X64Ctx* c) {
    static int on = -1;
    if (on < 0) {
        const char* v = std::getenv("MEW_ALLOC_HB");
        on = (v && v[0] == '1') ? 1 : 0;
    }
    if (!on) return;
    static uint64_t s_total = 0, s_next = 0, s_over = 0;
    static MewAllocBucket s_b[128];
    static int s_nb = 0;
    // v74：栈顶是 malloc 包装 0x140d6d1f8 内部的返回点（实测恒为 0x140d6d23c），
    // 分不出是谁要内存；真正的分配点是调用环里 operator new(0x140d3e0a4) 那一条的 ret。
    uint64_t key = 0;
    {
        CallRingTrace& _r = call_trace();
        const size_t _rn = _r.idx < CallRingTrace::N ? _r.idx : CallRingTrace::N;
        for (size_t _i = 1; _i <= _rn; ++_i) {
            const TraceEntry& _e = _r.buf[(_r.idx - _i) & (CallRingTrace::N - 1)];
            if (_e.va == 0x140d3e0a4ull) { key = _e.ret; break; }
        }
    }
    if (!key) key = mew_guest_ret(c);
    ++s_total;
    if (key) {
        bool hit = false;
        for (int i = 0; i < s_nb; ++i)
            if (s_b[i].key == key) { ++s_b[i].cnt; hit = true; break; }
        if (!hit) {
            if (s_nb < 128) { s_b[s_nb].key = key; s_b[s_nb].cnt = 1; ++s_nb; }
            else ++s_over;
        }
    }
    const uint64_t now = mew_now_ms();
    if (!s_next) s_next = now + 60000ull;
    if (now < s_next) return;
    s_next = now + 60000ull;
    std::fprintf(stderr, "[alloc] t=%llums window_total=%llu buckets=%d overflow=%llu\n",
                 (unsigned long long)now, (unsigned long long)s_total, s_nb,
                 (unsigned long long)s_over);
    for (int k = 0; k < 8; ++k) {
        int best = -1;
        for (int i = 0; i < s_nb; ++i)
            if (s_b[i].cnt && (best < 0 || s_b[i].cnt > s_b[best].cnt)) best = i;
        if (best < 0) break;
        const double pct = s_total ? (100.0 * (double)s_b[best].cnt / (double)s_total) : 0.0;
        std::fprintf(stderr, "[alloc]   #%d ret=0x%llx n=%llu (%.1f%%)\n", k + 1,
                     (unsigned long long)s_b[best].key, (unsigned long long)s_b[best].cnt, pct);
        s_b[best].cnt = 0;
    }
    for (int i = 0; i < s_nb; ++i) s_b[i].cnt = 0;
    s_total = 0;
    s_over = 0;
    std::fflush(stderr);
}

void shim_KERNEL32_HeapAlloc(X64Ctx* c) {
    // v25：把 HeapAlloc/HeapFree 也登记进 last_api。停摆期间主线程每秒几十万次
    // 小分配（caller=0x140d6d1f8），不登记的话 [threads] 的 last_api 会停在
    // 更早的某个 shim 上，看不出「空转里在分配」这件事。
    mew_api_hit("HeapAlloc");
    mew_alloc_hb_tick(c);
    size_t n = (size_t)arg2(c);
    uint32_t flags = (uint32_t)arg1(c);
    // 统一走固定 Guest 堆池：地址一定落在堆区，SAFE_MEM 用区间比较 O(1) 放行
    // 天文数字的申请（实测 malloc(2^64-0x2B0)、malloc(1GiB)）光凭尺寸看不出是谁算的，
    // 一超过阈值就把 guest 调用环打出来：那个减法溢出的现场才是要找的东西。
    if (n > (64u << 20)) call_trace().dump("huge alloc");
    uint64_t g = g_guest_heap.alloc(n ? n : 1, (flags & 0x8u) != 0);  // HEAP_ZERO_MEMORY=0x8
    // 返回 0 时把 caller 也打出来：这类请求通常是「路径解析器拿到坏指针后算出的天文数字」，
    // 栈上那一层的 caller 才是要查的对象。
    // 节流：HeapAlloc 是热路径，以前**每次调用都打**，run 46055985114 里
    // 0x140d1f7e4 的循环分配了几百万次 → runner.err 涨到 1.88 GB，artifact 没法读。
    // 前 2000 次全打（初始化现场够用），之后每 10 万次补一行计数，NULL 一律要打。
    static uint64_t logged = 0;
    ++logged;
    if (!g || logged <= 2000 || (logged % 100000) == 0)
        std::fprintf(stderr, "[shim] HeapAlloc(%zu, flags=0x%x)=0x%llx caller=0x%llx%s [n=%llu]\n",
                     n, flags, (unsigned long long)g, (unsigned long long)cur_fn_va(),
                     g ? "" : " (NULL: refused)", (unsigned long long)logged);
    ret0(c, g);
}

void shim_KERNEL32_HeapFree(X64Ctx* c) {
    mew_api_hit("HeapFree");
    uint64_t a = arg2(c);
    if (!a) { ret0(c, 1); return; }
    if (g_guest_heap.owns(a)) {
        g_guest_heap.free_block(a);
        ret0(c, 1);
    } else {
        std::fprintf(stderr, "[shim] HeapFree(0x%llx) ignored: outside guest heap pool\n",
                     (unsigned long long)a);
        ret0(c, 0);
    }
}

// ---------------- Heap 家族其余成员 ----------------
// 实测证据（run 45873066277）：HeapAlloc(16) 成功后 CRT 紧接着调 HeapReAlloc，
// 而 HeapReAlloc 当时只有自动生成的弱占位（打印 [UNIMPL API] 后返回 0），
// 调用方把 NULL 存进链表槽，下一轮读 [NULL+0x10] 就成了 fault=0x10。
// 结论：这一族必须是真实现，不能靠「返回非零假装成功」。
namespace {
constexpr uint32_t kHeapZeroMemory    = 0x8u;
constexpr uint32_t kHeapInPlaceOnly   = 0x10u;
}  // namespace

void shim_KERNEL32_HeapReAlloc(X64Ctx* c) {
    const uint32_t flags = (uint32_t)arg1(c);
    const uint64_t mem = arg2(c);
    size_t n = (size_t)arg3(c);
    static int logged = 0;
    const bool verbose = logged++ < 30;

    // 语义对齐 Windows：lpMem == NULL 等价于 HeapAlloc；dwBytes == 0 也要给有效指针
    if (!mem) {
        if (n > (64u << 20)) call_trace().dump("huge alloc(realloc)");
        uint64_t g = g_guest_heap.alloc(n ? n : 1, (flags & kHeapZeroMemory) != 0);
        if (!g && n > (1u << 24))
            std::fprintf(stderr, "[shim] HeapReAlloc(NULL, %zu) refused caller=0x%llx\n",
                         n, (unsigned long long)cur_fn_va());
        if (verbose)
            std::fprintf(stderr, "[shim] HeapReAlloc(NULL, %zu, flags=0x%x)=0x%llx (as alloc) caller=0x%llx\n",
                         n, flags, (unsigned long long)g, (unsigned long long)cur_fn_va());
        ret0(c, g);
        return;
    }
    if (!g_guest_heap.owns(mem)) {
        std::fprintf(stderr, "[shim] HeapReAlloc(0x%llx, %zu) refused: outside guest heap pool\n",
                     (unsigned long long)mem, n);
        ret0(c, 0);
        return;
    }
    if (n == 0) n = 1;
    const size_t old_cap = g_guest_heap.size_of(mem);  // 已对齐的物理大小
    size_t new_cap = (n + 15ULL) & ~static_cast<size_t>(15ULL);
    if (!new_cap) new_cap = 16;

    // 先试原地扩：只有「最新一块」能扩，bump 堆永远不缩
    if (g_guest_heap.grow_in_place(mem, new_cap, (flags & kHeapZeroMemory) != 0)) {
        g_guest_heap.set_requested(mem, n);
        if (verbose)
            std::fprintf(stderr, "[shim] HeapReAlloc(0x%llx -> %zu) in-place ok caller=0x%llx\n",
                         (unsigned long long)mem, n, (unsigned long long)cur_fn_va());
        ret0(c, mem);
        return;
    }
    if (flags & kHeapInPlaceOnly) {
        if (verbose)
            std::fprintf(stderr, "[shim] HeapReAlloc(0x%llx -> %zu) refused: IN_PLACE_ONLY\n",
                         (unsigned long long)mem, n);
        ret0(c, 0);
        return;
    }

    // 退化成 HeapAlloc + memcpy + 释放旧块（旧块内存不回收，杜绝 use-after-free）
    uint64_t p = g_guest_heap.alloc(n, false);
    // 堆池拒绝（size 是坏指针算出来的天文数字）时必须先返回 NULL，
    // 否则下面的 memcpy 会往地址 0 写，把「申请失败」变成「野写」。
    if (!p) {
        std::fprintf(stderr, "[shim] HeapReAlloc(0x%llx -> %zu) refused: pool declined caller=0x%llx\n",
                     (unsigned long long)mem, n, (unsigned long long)cur_fn_va());
        ret0(c, 0);
        return;
    }
    const size_t cp = old_cap < n ? old_cap : n;
    if (cp) {
        std::memcpy(reinterpret_cast<void*>((uintptr_t)(p + c->mem_bias)),
                    reinterpret_cast<const void*>((uintptr_t)(mem + c->mem_bias)), cp);
    }
    if ((flags & kHeapZeroMemory) && cp < n) {
        std::memset(reinterpret_cast<void*>((uintptr_t)(p + c->mem_bias + cp)), 0, n - cp);
    }
    // v123：同上，ReAlloc 的搬运也是直写，不经过 mem_write。
    mew_maphdr_host_write(p, p + (uint64_t)n, "HeapReAlloc");
    g_guest_heap.free_block(mem);
    if (verbose)
        std::fprintf(stderr, "[shim] HeapReAlloc(0x%llx -> %zu)=0x%llx (moved) caller=0x%llx\n",
                     (unsigned long long)mem, n, (unsigned long long)p,
                     (unsigned long long)cur_fn_va());
    ret0(c, p);
}

void shim_KERNEL32_HeapSize(X64Ctx* c) {
    uint64_t mem = arg2(c);
    size_t n = mem ? g_guest_heap.requested(mem) : 0;
    static int logged = 0;
    if (logged++ < 10)
        std::fprintf(stderr, "[shim] HeapSize(0x%llx)=%zu caller=0x%llx\n",
                     (unsigned long long)mem, n, (unsigned long long)cur_fn_va());
    ret0(c, n ? (uint64_t)n : (uint64_t)-1);
}

void shim_KERNEL32_HeapValidate(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_KERNEL32_HeapCompact(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_KERNEL32_HeapCreate(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_KERNEL32_HeapDestroy(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_KERNEL32_HeapSetInformation(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_KERNEL32_HeapQueryInformation(X64Ctx* c) {
    // (hHeap, HeapInformationClass, HeapInformation, HeapInformationLength, lpReturnLength)
    const uint64_t info = arg2(c);
    const size_t  len  = (size_t)arg3(c);
    if (info && len) std::memset(guest_ptr_from_ctx(c, info), 0, len);
    if (arg4(c)) mem_write<uint32_t>(c, arg4(c), 0);
    ret0(c, 1);
}

void shim_KERNEL32_FreeEnvironmentStringsW(X64Ctx* c) {
    // 与 GetEnvironmentStringsW 配对：那边是一次 guest_alloc 的常驻块，这里只需承认
    static int logged = 0;
    if (logged++ < 5)
        std::fprintf(stderr, "[shim] FreeEnvironmentStringsW(0x%llx) caller=0x%llx\n",
                     (unsigned long long)arg0(c), (unsigned long long)cur_fn_va());
    ret0(c, 1);
}

// ---------------- 文件 ----------------
void shim_KERNEL32_CreateFileW(X64Ctx* c) { mew_api_hit("CreateFileW");
    std::string path = find_case_insensitive(host_path_from_guest(c, arg0(c)));
    uint32_t access = (uint32_t)arg1(c);
    const char* mode = (access & 0x40000000u) ? "wb+" : ((access & 0x80000000u) ? "rb" : "rb");
    FILE* f = std::fopen(path.c_str(), mode);
    // fn= 是「当前所在的 guest 函数起点」（.pdata 口径），不是返回地址：
    // 这样日志里能直接按函数过滤（run 46169415454 的 CreateFileW 行没有 caller，无法定位调用者）。
    std::fprintf(stderr, "[shim] CreateFileW(\"%s\", 0x%x) = %p fn=0x%llx\n", path.c_str(), access,
                 (void*)f, (unsigned long long)cur_fn_va());
    if (!f) { ret0(c, (uint64_t)-1); return; }
    uint64_t h = HandleTable::instance().add(f);
    maybe_probe_gpak(f, h, path);
    ret0(c, h);
}

// CreateFileA：ANSI 版，语义与 W 版一致。原来没有垫片，落到自动弱桩返回 0，
// 调用方会当成「打不开文件」——而这条路径在日志里连痕迹都没有。
void shim_KERNEL32_CreateFileA(X64Ctx* c) {
    std::string win = guest_wstr(c, arg0(c));            // 复用同一套 W 字符处理
    std::string path = find_case_insensitive(host_path_from_guest(c, arg0(c)));
    uint32_t access = (uint32_t)arg1(c);
    const char* mode = (access & 0x40000000u) ? "wb+" : "rb";
    FILE* f = std::fopen(path.c_str(), mode);
    std::fprintf(stderr, "[shim] CreateFileA(\"%s\", 0x%x) = %p caller=0x%llx\n",
                 path.c_str(), access, (void*)f, (unsigned long long)cur_fn_va());
    (void)win;
    if (!f) { ret0(c, (uint64_t)-1); return; }
    ret0(c, HandleTable::instance().add(f));
}

// FindFirstFileExW：现代枚举入口，游戏完全可能只用它。先让它出声，
// 并把调用环打出来（前 3 次），这样「游戏是否开始找资源」有据可查。
// FindFirstFileExW 只是 FindFirstFileW 的带 flag 版本；infoLevel 我们一律按
// FindExInfoStandard 处理（dir/path 直接 stat 就有），所以共用同一套枚举。
void shim_KERNEL32_FindFirstFileExW(X64Ctx* c) { shim_KERNEL32_FindFirstFileW(c); }

// ---------------- USER32 的 DPI / Touch 系列 ----------------
// windows video driver 的 CreateDevice（0x140bfb770）会对 USER32.DLL 逐个
// GetProcAddress 取下面 8 个，包装函数 0x140c03100 在拿到 0 时会 SetError
// 并返回 0，而调用方紧跟 `test rax,rax; je <整个 CreateDevice 失败>`。
// 实测日志里这 8 个**全部返回 0x0**，于是 windows driver 永远建不起来，
// SDL_VideoInit 里 rdi 拿不到设备、_this 永远为 0、SDL_CreateWindow 入口即失败。
// 返回值按「成功」的语义给：BOOL 类给 1；context 类给一个非零句柄；
// awareness 给 1(DpiAwarenessUnaware) —— 这是最保守且不会触发重算的取值。
void shim_USER32_SetProcessDPIAware(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_SetProcessDpiAwarenessContext(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_SetThreadDpiAwarenessContext(X64Ctx* c) { ret0(c, 1); }   // 返回旧 ctx
void shim_USER32_GetThreadDpiAwarenessContext(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_GetAwarenessFromDpiAwarenessContext(X64Ctx* c) { ret0(c, 1); }  // UNAWARE
void shim_USER32_AreDpiAwarenessContextsEqual(X64Ctx* c) { ret0(c, arg0(c) == arg1(c) ? 1u : 0u); }
void shim_USER32_IsValidDpiAwarenessContext(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_RegisterTouchWindow(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_GetTouchInputInfo(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_CloseTouchInputHandle(X64Ctx* c) { ret0(c, 1); }

// ---------------- 路径规范化 + Local 堆（std::filesystem 的依赖）----------------
// MSVC 的 std::filesystem 需要绝对化/规范化路径时走这一组：
//   LocalAlloc -> GetFullPathNameW -> LocalFree
// 这三个我们**一个都没实现**，直接后果在 run 46085714325 里可见：
//   * UNIMPL API TABLE 只剩 LocalFree(distinct=1 total=2)，紧贴 RaiseException 之前
//   * GetFullPathNameW 一次都没出现 —— 因为 LocalAlloc 先失败，没缓冲区可用
//   * create_directories 的复核只查了盘符根（三次 GetFileAttributesExW("./")），
//     叶子路径一次都没查到，正好符合「规范化阶段就把路径丢了」
void shim_KERNEL32_LocalAlloc(X64Ctx* c) {
    const uint32_t flags = (uint32_t)arg0(c);
    const size_t n = (size_t)arg1(c);
    // LMEM_ZEROINIT = 0x40；统一走固定 Guest 堆池，地址一定落在堆区
    const uint64_t g = g_guest_heap.alloc(n ? n : 1, (flags & 0x40u) != 0);
    static int traced = 0;
    if (traced++ < 16)
        std::fprintf(stderr, "[shim] LocalAlloc(flags=0x%x, %zu) -> 0x%llx caller=0x%llx\n",
                     flags, n, (unsigned long long)g, (unsigned long long)cur_fn_va());
    ret0(c, g);
}
void shim_KERNEL32_LocalFree(X64Ctx* c) {
    // guest 堆没有逐个 free 的通道；Win32 语义里「成功返回 NULL」，
    // 所以返回 0 既符合语义，也不会让上游把 LocalFree 当成失败。
    ret0(c, 0);
}

void shim_KERNEL32_GetFullPathNameW(X64Ctx* c) {
    const std::string in = guest_wstr(c, arg0(c));
    const uint32_t cap = (uint32_t)arg1(c);
    const uint64_t buf = arg2(c);
    const uint64_t part = arg3(c);   // lpFilePart

    std::string s = in;
    for (char& ch : s) if (ch == '\\') ch = '/';
    if (s.size() < 2 || s[1] != ':') s = "C:/" + s;   // 我们只有一个盘：C:
    const std::string drv = s.substr(0, 2);
    const std::string rest = s.substr(2);
    const bool abs = !rest.empty() && rest[0] == '/';
    std::vector<std::string> segs;
    size_t i = 0;
    while (i < rest.size()) {
        while (i < rest.size() && rest[i] == '/') ++i;
        size_t j = i;
        while (j < rest.size() && rest[j] != '/') ++j;
        const std::string seg = rest.substr(i, j - i);
        if (seg == "..") { if (!segs.empty()) segs.pop_back(); }
        else if (!seg.empty() && seg != ".") segs.push_back(seg);
        i = j;
    }
    std::string out = drv + (abs ? "/" : "");
    for (size_t k = 0; k < segs.size(); ++k) {
        if (k) out += "/";
        out += segs[k];
    }
    const uint64_t need = (uint64_t)out.size() + 1;

    static int traced = 0;
    if (traced++ < 24)
        std::fprintf(stderr, "[shim] GetFullPathNameW(\"%s\") -> \"%s\" cap=%u caller=0x%llx\n",
                     in.c_str(), out.c_str(), cap, (unsigned long long)cur_fn_va());

    if (!buf || cap < need) { ret0(c, need); return; }   // 缓冲区不够：返回所需大小
    uint16_t* p = (uint16_t*)guest_ptr_from_ctx(c, buf);
    for (size_t k = 0; k < out.size(); ++k) p[k] = (uint16_t)(unsigned char)out[k];
    p[out.size()] = 0;
    if (part && guest_mapped(part, 8)) {
        uint64_t off = out.size();
        while (off > 0 && out[off - 1] != '/') --off;
        mem_write<uint64_t>(c, part, off < out.size() ? buf + off * 2 : 0);
    }
    ret0(c, (uint64_t)out.size());
}

// GetFileAttributesExW：拿不到时返回 FALSE 并置 last error。
// 同样先出声，避免「文件存在但游戏以为不存在」被静默吞掉。
void shim_KERNEL32_GetFileAttributesExW(X64Ctx* c) {
    const std::string raw  = guest_wstr(c, arg0(c));
    const std::string path = find_case_insensitive(host_path_from_guest(c, arg0(c)));
    const uint64_t out = arg2(c);   // lpFileInformation（第 3 个参数 = r8）
    // 以前这里只 fopen 判"能不能打开"，**一个字节都没往 lpFileInformation 写**。
    // MSVC 的 std::filesystem::create_directories 建完目录后正是用
    // GetFileAttributesExW（不是 GetFileAttributesW）复核：它读 dwFileAttributes，
    // 拿到 0 就认为「既不是目录也不是文件」，直接抛
    //   filesystem_error("create_directories: unknown error")
    // run 上实测就是 `[shim] GetFileAttributesExW("./")=TRUE` 却仍然抛异常 ——
    // 返回 TRUE 但结构是空的，等于什么都没说。
    struct stat st;
    // 空路径必须失败：Windows 上 GetFileAttributesExW(L"") 返回 FALSE 且
    // GetLastError=ERROR_PATH_NOT_FOUND(3)。以前我们把 "" 翻译成 "./" 然后报 TRUE，
    // 等于告诉 std::filesystem「这个并不存在的路径组件其实是个目录」，它就会一路
    // 走下去、最后抛 filesystem_error。run 46088817207 里连续三次
    //   [shim] GetFileAttributesExW(guest="" host="./")=TRUE attr=0x10
    // 紧接着就是 [cxx-eh] #2，证据链就在这里。
    const bool ok = !raw.empty() && !path.empty() && ::stat(path.c_str(), &st) == 0;
    if (!ok) mew_set_last_error(raw.empty() ? 3u : 2u);   // 3=PATH_NOT_FOUND / 2=FILE_NOT_FOUND
    const uint32_t attr = ok ? (S_ISDIR(st.st_mode) ? 0x10u : 0x80u) : 0u;
    if (ok && out) {
        // WIN32_FILE_ATTRIBUTE_DATA（36 字节，x64）
        //   +0  dwFileAttributes      DWORD
        //   +4  ftCreationTime        FILETIME (2 x DWORD)
        //   +12 ftLastAccessTime      FILETIME
        //   +20 ftLastWriteTime       FILETIME
        //   +28 nFileSizeHigh         DWORD
        //   +32 nFileSizeLow          DWORD
        // FILETIME 是「1601-01-01 起的 100ns 数」，和 unix time 差 11644473600 秒。
        const uint64_t ft = ((uint64_t)st.st_mtime + 11644473600ULL) * 10000000ULL;
        const uint64_t at = ((uint64_t)st.st_atime + 11644473600ULL) * 10000000ULL;
        const uint64_t sz = (uint64_t)st.st_size;
        mem_write<uint32_t>(c, out + 0,  attr);
        mem_write<uint32_t>(c, out + 4,  (uint32_t)(ft & 0xFFFFFFFFu));
        mem_write<uint32_t>(c, out + 8,  (uint32_t)(ft >> 32));
        mem_write<uint32_t>(c, out + 12, (uint32_t)(at & 0xFFFFFFFFu));
        mem_write<uint32_t>(c, out + 16, (uint32_t)(at >> 32));
        mem_write<uint32_t>(c, out + 20, (uint32_t)(ft & 0xFFFFFFFFu));
        mem_write<uint32_t>(c, out + 24, (uint32_t)(ft >> 32));
        mem_write<uint32_t>(c, out + 28, (uint32_t)(sz >> 32));
        mem_write<uint32_t>(c, out + 32, (uint32_t)(sz & 0xFFFFFFFFu));
    }
    static int traced = 0;
    if (traced++ < 24) {
        // 同时打 **guest 原始路径** 和翻译后的宿主路径：`std::filesystem` 抛异常时我们
        // 一直只看到翻译结果（连续三次都是 "./"），无法判断引擎到底问的是 C:\、C: 还是别的。
        std::fprintf(stderr,
                     "[shim] GetFileAttributesExW(guest=\"%s\" host=\"%s\" ptr=0x%llx)=%s attr=0x%x size=%lld caller=0x%llx\n",
                     raw.c_str(), path.c_str(), (unsigned long long)arg0(c),
                     ok ? "TRUE" : "FALSE", attr,
                     ok ? (long long)st.st_size : -1LL,
                     (unsigned long long)cur_fn_va());
    }
    ret0(c, ok ? 1u : 0u);
}

// ---- ReadFile 每调用耗时实测（纯观测，零行为改动）----
// 真包 5.13 GB 只读了 1.008 GB（246,117 次 x 4096），600 秒 = 单次 2.44 ms。
// 这个量级既可能是宿主侧（句柄锁 / stdio / ftell），也可能是 **guest 自己在两次读之间
// 做的解压与解析**。分不清就会把下一轮花在错的地方，所以直接量垫片内部占比：
// 每 30 秒打一行，shim_share 就是「读文件这件事」占墙钟的比例。
static inline uint64_t mew_now_ns() {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
static uint64_t g_rt_n = 0, g_rt_all = 0, g_rt_look = 0, g_rt_frd = 0;
static uint64_t g_rt_t0 = 0, g_rt_last = 0;
// v18：把「停下那一刻在读哪个偏移」记下来。run 46209419392 里 [rt] 在 wall=441s
// 之后一次都不再打印 —— n 停在 321,760（1.32 GB / 25.7%），glClear 也同时停住，
// 说明整个进程在那一点全面停摆，不是慢。偏移能反查 gpak 索引里是哪个资源。
static uint64_t g_rt_last_off = 0, g_rt_last_want = 0, g_rt_last_n = 0;
// v25b：用「距上一次读已经过去多久」判停摆，而不是「这一次等待期间有没有读」。
// run 46215889020 实测：原来的 s_last_rt_n 判据在 n=10,067 的启动期短停（last_want=65536）
// 就把 8 个名额用光了，真停摆（n=322,124 之后 437 秒）一条没打。
static uint64_t g_rt_last_read_ns = 0;

// ===== v108：ReadFile ring（只记 gpak 句柄，纯观测）=====
// 动机：`[gpak-io]` 上限 4,000 条，而 v104 一轮就有 314,893 次 ReadFile，尾部看不到。
// 「最后一次读之后有没有再请求下一块」是区分「读层卡住」和「上层不再请求」的唯一直接证据。
struct MewGpakRdRec {
    long off;
    uint32_t want;
    size_t got;
    uint64_t buf;
    uint64_t caller;
    unsigned long long seq;
};
static MewGpakRdRec g_gpak_ring[200];
static unsigned long long g_gpak_ring_head = 0;
static unsigned long long g_gpak_rd_total = 0;

static void mew_gpak_ring_push(long off, uint32_t want, size_t got, uint64_t buf,
                               uint64_t caller) {
    MewGpakRdRec& r = g_gpak_ring[g_gpak_ring_head % 200ull];
    r.off = off; r.want = want; r.got = got; r.buf = buf; r.caller = caller;
    r.seq = ++g_gpak_rd_total;
    ++g_gpak_ring_head;
}

// v113b（纯诊断修正）：原来 done 只允许打一次，而 v111/v107e 都在 n=85,327 处出现过
// gpak=1 的短读（off=5,134,616,316 读文件尾，want=65536 got=1788 然后 0），于是短读那次
// 就把唯一一次 dump 用掉，timeout 收尾时 ring 一个字都打不出来——而「最后一次读之后上层
// 还请求不请求下一块」的答案恰好在尾部。改成：短读最多打 2 次且不占名额，收尾 dump 永远打。
static void mew_gpak_ring_dump_ex(const char* why, int final_call) {
    static int n_short = 0, n_final = 0;
    if (final_call) { if (n_final++) return; }
    else if (n_short++ >= 2) return;
    const unsigned long long h = g_gpak_ring_head;
    const unsigned long long cnt = h < 200ull ? h : 200ull;
    std::fprintf(stderr,
                 "\n===== GPAK READ RING (%s) total=%llu head=%llu cnt=%llu =====\n",
                 why, g_gpak_rd_total, h, cnt);
    for (unsigned long long i = 0; i < cnt; ++i) {
        const MewGpakRdRec& r = g_gpak_ring[(h - cnt + i) % 200ull];
        std::fprintf(stderr,
                     "  [gpak-ring] seq=%llu off=%ld want=%u got=%zu diff=%d "
                     "buf=0x%llx caller=0x%llx\n",
                     r.seq, r.off, (unsigned)r.want, r.got,
                     (int)((long)r.want - (long)r.got),
                     (unsigned long long)r.buf, (unsigned long long)r.caller);
    }
    std::fprintf(stderr, "===== GPAK READ RING END =====\n");
    std::fflush(stderr);
}
static void mew_gpak_ring_dump(const char* why) { mew_gpak_ring_dump_ex(why, 0); }

void shim_KERNEL32_ReadFile(X64Ctx* c) { mew_api_hit("ReadFile");
    const uint64_t rt_a = mew_now_ns();
    if (!g_rt_t0) { g_rt_t0 = rt_a; g_rt_last = rt_a; }
    FILE* f = file_from_handle(arg0(c));
    uint64_t buf = arg1(c);
    uint32_t want = (uint32_t)arg2(c);
    uint64_t got_ptr = arg3(c);
    size_t got = 0;
    // 句柄查不到时以前是静默的：不打印、不报错、got=0 却返回 TRUE。
    // 「打开了 gpak 却一次读都没有」正是这个盲区造成的（is_gpak_handle 为假 -> 不打 [gpak-io]）。
    if (!f) {
        static int miss_rd = 0;
        if (miss_rd++ < 20)
            std::fprintf(stderr, "[file-miss] ReadFile(handle=0x%llx want=%u buf=0x%llx) caller=0x%llx\n",
                         (unsigned long long)arg0(c), (unsigned)want,
                         (unsigned long long)buf, (unsigned long long)cur_fn_va());
    }
    const uint64_t rt_b = mew_now_ns();
    const uint64_t rt_h = arg0(c);
    const bool gpak = f && is_gpak_handle(rt_h);
    if (f && buf && want) {
        got = std::fread(guest_ptr_from_ctx(c, buf), 1, want, f);
        // v123：fread 是**直写 guest 内存**，绕过 mem_write，所以值陷阱看不到它。
        // 这里把这次写入的区间交给 map 头守卫（只在有疑似 map 头时才做，开销可忽略）。
        if (got) mew_maphdr_host_write(buf, buf + (uint64_t)got, "ReadFile");
    }
    // 每 1000 次采一次偏移（322 次 ftell，代价可忽略）：既能看轨迹，
    // 又能定位「最后一次读停在哪个偏移」。
    if (f && (g_rt_n % 1000) == 0) {
        g_rt_last_off = (uint64_t)std::ftell(f);
        g_rt_last_want = want;
        g_rt_last_n = g_rt_n;
    }
    const uint64_t rt_c = mew_now_ns();
    g_rt_look += rt_b - rt_a;
    g_rt_frd  += rt_c - rt_b;
    g_rt_all  += rt_c - rt_a;
    ++g_rt_n;
    g_rt_last_read_ns = rt_c;
    if (rt_c - g_rt_last > 30000000000ull) {
        g_rt_last = rt_c;
        const double wall = (double)(rt_c - g_rt_t0) / 1e9;
        const double share = wall > 0 ? 100.0 * (double)g_rt_all / (wall * 1e9) : 0.0;
        std::fprintf(stderr,
            "[rt] n=%llu wall=%.0fs reads_per_s=%.0f avg_us=%.1f lookup_us=%.1f fread_us=%.1f shim_share=%.2f%%"
            " last_off=%llu last_want=%llu last_n=%llu handle=0x%llx gpak=%d\n",
            (unsigned long long)g_rt_n, wall,
            wall > 0 ? (double)g_rt_n / wall : 0.0,
            (double)g_rt_all / (double)g_rt_n / 1000.0,
            (double)g_rt_look / (double)g_rt_n / 1000.0,
            (double)g_rt_frd / (double)g_rt_n / 1000.0,
            share,
            (unsigned long long)g_rt_last_off,
            (unsigned long long)g_rt_last_want,
            (unsigned long long)g_rt_last_n,
            (unsigned long long)rt_h, gpak ? 1 : 0);
    }
    // v102：读停在第 3,521,094,427 偏移上（last_off 只是第 3000 次读的 ftell 采样）。
    // 到底是「gpak 读到文件尾」还是「读少了」，得看 want/got 的差与是不是 gpak 句柄。
    // 只在短读（含 got==0 的 EOF）时打，前 20 条，正常路径零开销。
    if (f && want && got < want) {
        static int short_n = 0;
        if (short_n < 20) {
            ++short_n;
            std::fprintf(stderr,
                         "[rt-short] n=%llu handle=0x%llx gpak=%d off=%lld want=%u got=%zu caller=0x%llx\n",
                         (unsigned long long)g_rt_n, (unsigned long long)rt_h, gpak ? 1 : 0,
                         (long long)std::ftell(f), (unsigned)want, got,
                         (unsigned long long)cur_fn_va());
        }
    }
    if (got_ptr) mem_write<uint32_t>(c, got_ptr, (uint32_t)got);
    // gpak 专属 IO 日志：loader 按什么偏移、要多少、实际拿到多少。
    // 没有这三个数就没法判「目录解析失败」是偏移算错还是读少了；前 200 条足够。
    //
    // **只在真正要打日志时才 ftell**：以前 off0 是无条件算的，245,917 次
    // 白算的 ftell 里只有 200 次被用到。glibc 的 ftell 对读流要走
    // _IO_seekoff，等于每次 ReadFile 多一次 lseek —— 真包 5.13 GB 的加载
    // 只走完 1.0 GB（[gpak-io] want 全是 4096，API 表 ReadFile 246,117 次），
    // 600 秒用尽也没读完，这条热路径必须瘦下来。
    if (gpak) {
        static int g_gpak_rd = 0;
        // v103：原来上限 200 只覆盖开头 819 KB，看不到「读完 aitest.lvl 之后到底有没有
        // 再去碰 spawns.gon / tiles.gon」。整轮 gpak 读只有 3,291 次（≈3,072 次是
        // aitest.lvl 全文 + 219 次零散），所以放到 4,000 就能把**全部**读偏移都记下来，
        // 约 360 KB，且这是唯一能拿到读序列的位置。
        const long off1 = std::ftell(f);
        if (g_gpak_rd++ < 4000) {
            const long off0 = std::ftell(f);
            std::fprintf(stderr, "[gpak-io] ReadFile off=%ld want=%u got=%zu boff=%llu caller=0x%llx\n",
                         off0, (unsigned)want, got, (unsigned long long)buf,
                         (unsigned long long)cur_fn_va());
        }
        // v123：采样目标块容量。fread 一次写 want 字节，如果 want > 该块的分配容量，
        // 越界部分就落在邻居对象上——而邻居里就有 reader 的 map 头（map = sink+0x40）。
        // 这条不需要复现频率，只要能证明"容量够不够"。
        if ((g_rt_n % 1000ull) == 0ull) {
            size_t cap = 0;
            const bool hit = (buf != 0) && g_guest_heap.block_size_of(buf, cap);
            std::fprintf(stderr,
                         "[rt-cap] n=%llu buf=0x%llx want=%u cap=%zu hit=%d over=%lld caller=0x%llx\n",
                         (unsigned long long)g_rt_n, (unsigned long long)buf, (unsigned)want,
                         cap, hit ? 1 : 0,
                         hit ? (long long)((long long)want - (long long)cap) : 0ll,
                         (unsigned long long)cur_fn_va());
        }
        // v108：每条都进 ring（留最后 200 条），短读立刻倒出。
        // 注意 ftell 是 fread 之后取的，off1 是**读完**位置：起点 = off1 - got。
        // （[gpak-io] 那条老日志用的也是 off1，所以它打的是下一次读的位置。）
        mew_gpak_ring_push(off1 - (long)got, (uint32_t)want, got, buf,
                           (unsigned long long)cur_fn_va());
        if (got < (size_t)want) mew_gpak_ring_dump("short-read");
    }
    ret0(c, 1);
}

// ---- guest stdio 观测（只计数，零行为改动）----
// 背景：GetStdHandle 早就把 0x1001/0x1002 真正绑到了宿主 stream，WriteFile 也真的会
// fwrite + fflush，可 runner.err 里 guest 自己一个字节都没出现过（[game] 0 行）。
// 到底是「CRT 根本没写」还是「写了但我们丢了」，光看日志分不开，这里加一组计数器。
static uint64_t g_wr_stdout = 0, g_wr_stderr = 0, g_wr_file = 0, g_wr_nofile = 0;
static int g_wr_traced = 0;

void shim_KERNEL32_WriteFile(X64Ctx* c) {
    FILE* f = file_from_handle(arg0(c));
    uint64_t buf = arg1(c);
    uint32_t want = (uint32_t)arg2(c);
    uint64_t got_ptr = arg3(c);
    size_t got = 0;
    // 标准句柄放行 guest 自己的输出，但要设总量预算：游戏/SDL 一旦刷屏会把 runner.err
    // 撑爆（上一轮 16k 行已经不小），4 MB 之后再来的直接吞掉并留一行说明。
    static uint64_t stdio_left = 4ull << 20;
    const uint64_t h = arg0(c);
    const bool is_std = (h == 0x1001 || h == 0x1002);
    // ---- 观测：前 60 次 WriteFile 连内容和 caller 一起打 ----
    // file=0 且 is_std 为真 => 句柄表里没有 FILE*，内容会被静默丢掉；
    // is_std 为真而整轮一次都没打 => CRT 的 stderr 压根没走到 WriteFile（另一条上游问题）。
    if (h == 0x1001) ++g_wr_stdout;
    else if (h == 0x1002) ++g_wr_stderr;
    else if (f) ++g_wr_file;
    else ++g_wr_nofile;
    if (g_wr_traced++ < 60) {
        std::fprintf(stderr, "[wr] h=0x%llx want=%u file=%d caller=0x%llx\n",
                     (unsigned long long)h, (unsigned)want, f ? 1 : 0,
                     (unsigned long long)cur_fn_va());
        if (is_std && f && buf && want && guest_mapped(buf, 1)) {
            const unsigned n = want < 64u ? want : 64u;
            // 探针不许让进程崩：整段 n 字节先判映射，再按字节 mem_read。
            if (guest_mapped(buf, n)) {
                std::fprintf(stderr, "[wr]   hex=");
                for (unsigned i = 0; i < n; ++i)
                    std::fprintf(stderr, "%02x", (unsigned)mem_read<uint8_t>(c, buf + i));
                std::fprintf(stderr, " |");
                for (unsigned i = 0; i < n; ++i) {
                    const unsigned char ch = mem_read<uint8_t>(c, buf + i);
                    std::fputc((ch >= 32 && ch < 127) ? (int)ch : '.', stderr);
                }
                std::fprintf(stderr, "|\n");
            }
        }
    }
    if (is_std && stdio_left == 0) {
        if (got_ptr) mem_write<uint32_t>(c, got_ptr, 0);
        ret0(c, 1);
        return;
    }
    if (f && buf && want) {
        size_t take = want;
        if (is_std && (uint64_t)take > stdio_left) take = (size_t)stdio_left;
        got = std::fwrite(guest_ptr_from_ctx(c, buf), 1, take, f);
        if (is_std) {
            stdio_left -= (uint64_t)got;
            std::fflush(f);
            if (stdio_left == 0) std::fprintf(stderr, "[shim] guest stdio 预算 4 MB 用完，之后丢弃\n");
        }
    }
    if (got_ptr) mem_write<uint32_t>(c, got_ptr, (uint32_t)got);
    ret0(c, 1);
}

void shim_KERNEL32_SetFilePointerEx(X64Ctx* c) {
    FILE* f = file_from_handle(arg0(c));
    int64_t dist = (int64_t)arg1(c);
    uint32_t method = (uint32_t)arg3(c);
    int whence = method == 1 ? SEEK_CUR : (method == 2 ? SEEK_END : SEEK_SET);
    int rc = f ? fseek(f, (long)dist, whence) : -1;
    if (!f) {
        static int miss_sp = 0;
        if (miss_sp++ < 20)
            std::fprintf(stderr, "[file-miss] SetFilePointerEx(handle=0x%llx dist=%lld method=%u) caller=0x%llx\n",
                         (unsigned long long)arg0(c), (long long)dist, (unsigned)method,
                         (unsigned long long)cur_fn_va());
    }
    // **Windows 契约：第 3 个参数 lpNewFilePointer（r8）必须写回新的绝对位置。**
    // 以前只 ret0(BOOL)、输出参数一个字不写 —— 调用方读到的是自己栈上的残值。
    // 「seek 到 X 再读」是 gpak 目录表的标准解析写法（[gpak-io] 就是为它加的）。
    long pos = (rc == 0 && f) ? std::ftell(f) : -1;
    if (rc == 0 && arg2(c)) mem_write<int64_t>(c, arg2(c), (int64_t)pos);
    if (f && is_gpak_handle(arg0(c))) {
        static int g_gpak_sp = 0;
        if (g_gpak_sp++ < 200)
            std::fprintf(stderr, "[gpak-io] SetFilePointerEx dist=%lld method=%u new=%ld caller=0x%llx\n",
                         (long long)dist, (unsigned)method, pos,
                         (unsigned long long)cur_fn_va());
    }
    ret0(c, rc == 0 ? 1 : 0);
}

void shim_KERNEL32_GetFileSizeEx(X64Ctx* c) {
    mew_api_hit("GetFileSizeEx");
    FILE* f = file_from_handle(arg0(c));
    long size = 0;
    bool got = false;
    if (f) {
        // 同 GetFileSize：优先 fstat，避免为「问大小」去挪 FILE 偏移（ReadFile 的位置状态）。
        struct stat st;
        if (::fstat(::fileno(f), &st) == 0 && st.st_size > 0) { size = (long)st.st_size; got = true; }
        if (!got) {
            const long cur = std::ftell(f);
            if (std::fseek(f, 0, SEEK_END) == 0) size = std::ftell(f);
            std::fseek(f, cur, SEEK_SET);
        }
    }
    if (!f) {
        static int miss_gs = 0;
        if (miss_gs++ < 20)
            std::fprintf(stderr, "[file-miss] GetFileSizeEx(handle=0x%llx) caller=0x%llx\n",
                         (unsigned long long)arg0(c), (unsigned long long)cur_fn_va());
    }
    if (arg1(c)) mem_write<int64_t>(c, arg1(c), (int64_t)size);
    // 这个数必须 > 2^32（真包 5,134,616,316），打一行就能确认没有 32 位截断。
    if (f && is_gpak_handle(arg0(c)))
        std::fprintf(stderr, "[gpak-io] GetFileSizeEx size=%ld caller=0x%llx\n",
                     size, (unsigned long long)cur_fn_va());
    ret0(c, f ? 1 : 0);
}

void shim_KERNEL32_CloseHandle(X64Ctx* c) {
    uint64_t h = arg0(c);
    // gpak 句柄的关闭是「打开后一次没读」这条链上的关键节点：提前关 = 还有别的门
    // 在拦；一直开着没关 = 卡在读完之后的阶段。只对 gpak 打，最多 8 行。
    if (is_gpak_handle(h)) {
        static int g_gpak_close = 0;
        if (g_gpak_close++ < 8)
            std::fprintf(stderr, "[gpak-io] CloseHandle h=0x%llx caller=0x%llx\n",
                         (unsigned long long)h, (unsigned long long)cur_fn_va());
        forget_gpak_handle(h);
    }
    FILE* f = file_from_handle(h);
    if (f) std::fclose(f);
    HandleTable::instance().erase(h);
    // 作废所有线程的 (handle, FILE*) 缓存：句柄值会被 next_ 复用，
    // 缓存不清就会把新句柄解析成已经 fclose 的旧 FILE*。
    handle_table_bump();
    ret0(c, 1);
}

void shim_KERNEL32_FlushFileBuffers(X64Ctx* c) {
    FILE* f = file_from_handle(arg0(c));
    if (f) std::fflush(f);
    ret0(c, 1);
}

// ---------------- 线程/TLS/同步 ----------------
void shim_KERNEL32_TlsAlloc(X64Ctx* c) {
    std::lock_guard<std::mutex> lk(g_tls_mu);
    for (int i = 1; i < 1024; ++i) if (!g_tls_used[i]) { g_tls_used[i] = true; ret0(c, i); return; }
    ret0(c, (uint64_t)-1);
}

void shim_KERNEL32_TlsFree(X64Ctx* c) {
    uint32_t i = (uint32_t)arg0(c);
    if (i < 1024) g_tls_used[i] = false;
    ret0(c, 1);
}

// x64 Windows 上 TLS 只有**一份**真相：TEB+TlsSlots（`gs:[0x58 + 8*index]`）。
// `__declspec(thread)` 变量是编译器直接发 `mov rax, gs:[0x58 + 8*index]` 读的，
// 根本不经过 TlsGetValue。之前这里写的是宿主侧 thread_local g_tls[]，于是两条路
// 互不可见——线程局部变量在模拟器里永远是 0，CRT 拿它当对象指针就会崩
//（stage3 实测：0x140d6d140 里 `mov [rax],ebx` 写到 0xc06b57238）。
// 现在两个 API 直接读写伪 TEB 的 TlsSlots，和编译器生成的访问路径对齐；
// 索引 >=64 的仍然落在宿主数组里（Windows 那边是 TlsExpansionSlots）。
// TEB+0x58 = ThreadLocalStoragePointer → 指向 64 项指针数组；模块的 TLS 块挂在
// 数组[_tls_index] 上（和 MSVC 生成的 `mov rax,gs:[58h]; mov r14,[rax+idx*8]` 对齐）。
static uint64_t tls_slot_addr(X64Ctx* c, uint32_t idx) {
    uint64_t arr = mem_read<uint64_t>(c, c->gs_base + 0x58);
    if (!arr) return 0;
    return arr + (uint64_t)idx * 8;
}

void shim_KERNEL32_TlsGetValue(X64Ctx* c) {
    uint32_t i = (uint32_t)arg0(c) & 1023;
    uint64_t a = (i < 64) ? tls_slot_addr(c, i) : 0;
    if (a) { ret0(c, mem_read<uint64_t>(c, a)); return; }
    ret0(c, g_tls[i]);
}

void shim_KERNEL32_TlsSetValue(X64Ctx* c) {
    uint32_t i = (uint32_t)arg0(c) & 1023;
    uint64_t a = (i < 64) ? tls_slot_addr(c, i) : 0;
    if (a) mem_write<uint64_t>(c, a, arg1(c));
    else g_tls[i] = arg1(c);
    ret0(c, 1);
}

void shim_KERNEL32_InitializeCriticalSection(X64Ctx* c) {
    pthread_mutex_t* m = new pthread_mutex_t;
    // Windows 的 CRITICAL_SECTION 是可重入锁；pthread 默认互斥锁不可重入。
    // 用默认属性会让"同一执行流二次 EnterCriticalSection"永久自旋
    //（实测锁表下标 7：_lock(7) 之后再 _lock(7)，15 次采样栈完全不变）。
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(m, &attr);
    pthread_mutexattr_destroy(&attr);
    if (arg0(c)) mem_write<uint64_t>(c, arg0(c), (uint64_t)((int64_t)(uintptr_t)m - c->mem_bias));
    ret0(c, 1);
}

// Windows 的 CRITICAL_SECTION 是可重入的。pthread 的 RECURSIVE 属性在部分构建里
// 没生效（实测同一 cs=0x1413bb298 二次进入直接堵死），所以这里自己记深度：
// 只在 0->1 时真正 lock，1->0 时 unlock，中间的重入只加计数。
//
// ★ 深度必须是**每线程一份**：Windows 的 CRITICAL_SECTION 归属是「当前线程」，
// pthread_mutex 是非递归的。以前 g_cs_depth 是进程级全局，真线程模式下线程 B
// 进入 A 已持有的同一个 cs 时看到 d 变成 2 → **根本不 lock 就进了临界区**，
// 互斥彻底失效。run 46145562592 里 worker 线程在 0x140d77340 把 0x1413bb7f0
// 那张 128 项分块表读成 0（正常路径不可能为 0：进搜索分支前刚用 jne 判过
// table[ebx] != 0，且 r8 == ebx），最可能就是这种「假互斥」造成的竞态。
// 改成 thread_local 后：B 自己的计数是 0->1，会真的去 lock。
thread_local std::unordered_map<uint64_t, int> g_cs_depth;

// 静态/零初始化的 CRITICAL_SECTION：Windows 里这种对象（.data 里的 {0}）必须先
// InitializeCriticalSection 才有内核对象；但实测程序里有大量「静态 CS 直接用」的写法，
// 我们的垫片以前看到 mutex 槽是 0 就整段跳过 pthread_mutex_lock —— 临界区等于没锁，
// 这正是「rdi 被别的线程踩成 IMUL 残值」这类竞态的温床（run 46149048002，6 条表族 SAFE）。
// 这里做延迟初始化：第一次用到时补一把真 mutex 并写回 guest 结构。
std::mutex g_cs_init_mu;
// CS 观测开关：MEW_CS_LOG_N（上限，默认 40；<=0 不封顶）/ MEW_CS_LOG_MIN（只记 cs >= min，默认 0）。
// 以前 40 条上限在 398 行就用完，而表族 SAFE 落在 3,617 行——关键区间完全没观测。
static bool cs_log_want(uint64_t cs, int& seen) {
    static const long long cap = [] {
        const char* e = std::getenv("MEW_CS_LOG_N");
        return e ? (long long)std::atoll(e) : 40LL;
    }();
    static const uint64_t min_cs = [] {
        const char* e = std::getenv("MEW_CS_LOG_MIN");
        return e ? (uint64_t)std::strtoull(e, nullptr, 0) : 0ULL;
    }();
    if (cs < min_cs) return false;
    if (cap <= 0) return true;
    return seen++ < cap;
}

static uint64_t ensure_cs_mutex(X64Ctx* c, uint64_t cs) {
    uint64_t m = cs ? mem_read<uint64_t>(c, cs) : 0;
    if (m || !cs) return m;
    std::lock_guard<std::mutex> lk(g_cs_init_mu);
    m = mem_read<uint64_t>(c, cs);
    if (!m) {
        pthread_mutex_t* pm = new pthread_mutex_t;
        pthread_mutex_init(pm, nullptr);
        m = (uint64_t)((int64_t)(uintptr_t)pm - (int64_t)c->mem_bias);
        mem_write<uint64_t>(c, cs, m);
        static int logged = 0;
        if (logged++ < 20)
            std::fprintf(stderr, "[shim] 延迟初始化 CS 0x%llx -> mutex 0x%llx\n",
                         (unsigned long long)cs, (unsigned long long)m);
    }
    return m;
}

// v104：Enter / Leave 配对计数。0x140d51fa4（LeaveCS 的 this 调整 thunk）此前被当成
// 未映射目标假返回 3,335 次，等于「拿到锁但从不解锁」。这里直接量 enter/leave 的差值：
//   diff 持续为正且扩大 → 仍在漏解锁
//   underflow 增长        → 反向：有 Leave 没配对的 Enter
static std::atomic<unsigned long long> g_cs_enter{0}, g_cs_leave{0}, g_cs_under{0};

void shim_KERNEL32_EnterCriticalSection(X64Ctx* c) {
    // v25：登记到 last_api。这个 shim 会**无限期**阻塞在 pthread_mutex_lock 上，
    // 如果线程是卡在抢锁上，[threads] 里必须能看出是它，而不是上一次调用的残留值。
    mew_api_hit("EnterCriticalSection");
    {
        const unsigned long long ne = g_cs_enter.fetch_add(1, std::memory_order_relaxed) + 1;
        if ((ne % 200000ull) == 0) {
            const unsigned long long nl = g_cs_leave.load(std::memory_order_relaxed);
            std::fprintf(stderr, "[csstat] enter=%llu leave=%llu diff=%lld underflow=%llu\n",
                         ne, nl, (long long)(ne - nl),
                         g_cs_under.load(std::memory_order_relaxed));
        }
    }
    uint64_t cs = arg0(c);
    uint64_t m = ensure_cs_mutex(c, cs);
    int d = ++g_cs_depth[cs];   // thread_local：只看本线程的重入深度
    static int seen = 0;
    if (cs_log_want(cs, seen))
        std::fprintf(stderr, "[shim] EnterCS(cs=0x%llx mutex=0x%llx depth=%d)\n",
                     (unsigned long long)cs, (unsigned long long)m, d);
    if (d == 1 && m) {
        // v101：先 trylock 判争用。快路径与 pthread_mutex_lock 等价（同一条原子指令），
        // 不加任何全局表/全局锁，避免把百万级调用量变成哈希查找；只有真争用时才打现场。
        pthread_mutex_t* pm = (pthread_mutex_t*)(uintptr_t)((int64_t)m + c->mem_bias);
        if (pthread_mutex_trylock(pm) != 0) {
            static std::mutex mu;
            static int n = 0;
            bool log = false;
            {
                std::lock_guard<std::mutex> lk(mu);
                if (n++ < 8) log = true;
            }
            if (log) {
                std::fprintf(stderr,
                             "[cslock] BLOCK cs=0x%llx waiter=0x%llx caller=0x%llx rsp=0x%llx rcx=0x%llx\n",
                             (unsigned long long)cs,
                             (unsigned long long)pthread_self(),
                             (unsigned long long)cur_fn_va(),
                             (unsigned long long)(c ? c->rsp : 0),
                             (unsigned long long)(c ? c->rcx : 0));
            }
            pthread_mutex_lock(pm);
        }
    }
    ret0(c, 1);
}

void shim_KERNEL32_LeaveCriticalSection(X64Ctx* c) {
    mew_api_hit("LeaveCriticalSection");
    g_cs_leave.fetch_add(1, std::memory_order_relaxed);
    uint64_t cs = arg0(c);
    uint64_t m = ensure_cs_mutex(c, cs);
    int d = 0;
    auto it = g_cs_depth.find(cs);
    if (it != g_cs_depth.end() && it->second > 0) d = --it->second;
    else g_cs_under.fetch_add(1, std::memory_order_relaxed);   // 没有配对的 Enter：反向失衡
    static int seen = 0;
    if (cs_log_want(cs, seen))
        std::fprintf(stderr, "[shim] LeaveCS(cs=0x%llx mutex=0x%llx depth=%d)\n",
                     (unsigned long long)cs, (unsigned long long)m, d);
    if (d == 0 && m) pthread_mutex_unlock((pthread_mutex_t*)(uintptr_t)((int64_t)m + c->mem_bias));
    ret0(c, 1);
}

void shim_KERNEL32_DeleteCriticalSection(X64Ctx* c) { (void)c; ret0(c, 1); }

// ---------------- 时间 ----------------
void shim_KERNEL32_QueryPerformanceCounter(X64Ctx* c) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t v = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
    if (arg0(c)) mem_write<int64_t>(c, arg0(c), v);
    ret0(c, 1);
}

void shim_KERNEL32_QueryPerformanceFrequency(X64Ctx* c) {
    if (arg0(c)) mem_write<int64_t>(c, arg0(c), 1000000000LL);
    ret0(c, 1);
}

void shim_KERNEL32_Sleep(X64Ctx* c) { usleep((useconds_t)((uint32_t)arg0(c) * 1000u)); ret0(c, 0); }
void shim_KERNEL32_GetTickCount(X64Ctx* c) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    ret0(c, (uint32_t)(ts.tv_sec * 1000ull + ts.tv_nsec / 1000000ull));
}
void shim_KERNEL32_GetTickCount64(X64Ctx* c) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    ret0(c, (uint64_t)(ts.tv_sec * 1000ull + ts.tv_nsec / 1000000ull));
}

// ---------------- 模块/调试/杂项 ----------------
void shim_KERNEL32_GetLastError(X64Ctx* c) {
    // run 46157938266 的教训：修掉 1813 之后，错误格式化器读到的变成一个**陈旧的真值** 2
    // （ERROR_FILE_NOT_FOUND，来源是我们 GetFileAttributesExW 对 settings.txt 的正常失败探测），
    // 15 次格式化全是 2 —— 也就是说 SDL/引擎报的错和我们以为的失败点根本不是一件事。
    // 这里把「谁在读 last error、读到什么」打出来，第一次就能把陈旧值的来源钉死。
    static int traced = 0;
    if (traced++ < 40)
        std::fprintf(stderr, "[shim] GetLastError() -> %u caller=0x%llx\n",
                     (unsigned)g_last_error, (unsigned long long)cur_fn_va());
    ret0(c, (uint64_t)g_last_error);
}
void shim_KERNEL32_SetLastError(X64Ctx* c) { g_last_error = (uint32_t)arg0(c); ret0(c, 0); }
void shim_KERNEL32_GetModuleHandleW(X64Ctx* c) { ret0(c, 0x140000000ULL); }
void shim_KERNEL32_GetModuleHandleA(X64Ctx* c) { ret0(c, 0x140000000ULL); }
void shim_KERNEL32_GetModuleFileNameW(X64Ctx* c) { ret0(c, 0); }
void shim_KERNEL32_IsDebuggerPresent(X64Ctx* c) { ret0(c, 0); }
void shim_KERNEL32_GetCurrentProcessId(X64Ctx* c) { ret0(c, (uint64_t)getpid()); }
// GetCurrentThreadId 返回的是 **DWORD（32 位线程号）**，不是指针。
// 旧实现直接返回 pthread_self() 的 64 位指针，只要客代码把它截到 32 位存进结构里再比较，
// 得到的就是一个指针残值。MSVC 的函数内 static 正是这么用的：_Init_thread_header 把当前
// tid 写进 _Init_once_t+0x48，下一次拿它判断「是不是同一线程重入」。
// run 46131162726 实测那个字段是 0x146f3fc0 —— 就是 pthread_self() 的低 32 位。
// 这里改成真正稳定的小整数：每个宿主线程首次调用时分配 0x101、0x102…
static uint32_t mew_thread_id() {
    static uint32_t g_next_tid = 0x100;
    static thread_local uint32_t g_my_tid = 0;
    if (!g_my_tid) g_my_tid = __atomic_add_fetch(&g_next_tid, 1u, __ATOMIC_SEQ_CST);
    return g_my_tid;
}
void shim_KERNEL32_GetCurrentThreadId(X64Ctx* c) { ret0(c, (uint64_t)mew_thread_id()); }
void shim_KERNEL32_GetSystemInfo(X64Ctx* c) {
    // SYSTEM_INFO（x64 布局，48 字节）。旧实现把页大小写到了 p+20（那是
    // lpMaximumApplicationAddress 的中间），且把架构报成 x86；这里按 1 核 ARM64 填。
    const uint64_t p = arg0(c);
    if (p) {
        std::memset(guest_ptr_from_ctx(c, p), 0, 48);
        mem_write<uint16_t>(c, p + 0, 12);                 // PROCESSOR_ARCHITECTURE_ARM64
        mem_write<uint32_t>(c, p + 4, 0x4000);             // dwPageSize
        mem_write<uint64_t>(c, p + 8, 0x10000);            // lpMinimumApplicationAddress
        mem_write<uint64_t>(c, p + 16, 0x7FFFFFFEFFFFULL); // lpMaximumApplicationAddress
        mem_write<uint64_t>(c, p + 24, 1);                 // dwActiveProcessorMask
        mem_write<uint32_t>(c, p + 32, 1);                 // dwNumberOfProcessors
        mem_write<uint32_t>(c, p + 36, 1);                 // dwProcessorType
        mem_write<uint32_t>(c, p + 40, 0x10000);           // dwAllocationGranularity
        mem_write<uint16_t>(c, p + 44, 8);                 // wProcessorLevel
        mem_write<uint16_t>(c, p + 46, 0);                 // wProcessorRevision
    }
    ret0(c, 0);
}
void shim_KERNEL32_InitializeSListHead(X64Ctx* c) { if (arg0(c)) mem_write<uint64_t>(c, arg0(c), 0); ret0(c, 0); }
void shim_KERNEL32_SetUnhandledExceptionFilter(X64Ctx* c) { ret0(c, 0); }
void shim_KERNEL32_UnhandledExceptionFilter(X64Ctx* c) { ret0(c, 1); }

void shim_KERNEL32_MultiByteToWideChar(X64Ctx* c) {
    // (CodePage, dwFlags, lpMultiByteStr, cbMultiByte, lpWideCharStr, cchWideChar)
    // **返回 0 就是失败**。旧实现是 `(void)c; ret0(c, 0);` —— 和 GetCurrentDirectoryW 同病：
    // MSVC 的 std::filesystem 做窄→宽（path::wstring / 错误消息）时会用它，拿到 0 就
    // 当失败，最终翻成一个没有任何数字的 error_code。
    // 按 UTF-8 解码成 UTF-16：游戏内路径与消息全是 ASCII，CP_ACP 在真机上也等价于
    // 当前 ANSI 代码页，这里统一按 UTF-8 处理（非 ASCII 遇到再按日志里的 cp 分支）。
    const uint32_t cp  = (uint32_t)arg0(c);
    const uint64_t src = arg2(c);
    const int      cb  = (int)arg3(c);
    const uint64_t dst = arg4(c);
    const int      cch = (int)arg5(c);
    if (!src) { mew_set_last_error(87); ret0(c, 0); return; }   // ERROR_INVALID_PARAMETER

    const bool nul_term = cb < 0;
    size_t nbytes = 0;
    if (nul_term) {
        const char* p = (const char*)guest_ptr_from_ctx(c, src);
        nbytes = p ? std::strlen(p) + 1 : 0;
    } else {
        nbytes = (size_t)cb;
    }

    std::vector<uint16_t> w;
    w.reserve(nbytes + 1);
    for (size_t i = 0; i < nbytes;) {
        const uint8_t b = mem_read<uint8_t>(c, src + i);
        if (b == 0) { w.push_back(0); ++i; if (nul_term) break; continue; }
        uint32_t cpv = b;
        size_t extra = 0;
        if (b >= 0xF0)      { cpv = b & 0x07u; extra = 3; }
        else if (b >= 0xE0) { cpv = b & 0x0Fu; extra = 2; }
        else if (b >= 0xC0) { cpv = b & 0x1Fu; extra = 1; }
        ++i;
        for (size_t k = 0; k < extra && i < nbytes; ++k, ++i)
            cpv = (cpv << 6) | (uint32_t)(mem_read<uint8_t>(c, src + i) & 0x3Fu);
        if (cpv < 0x10000u) {
            w.push_back((uint16_t)cpv);
        } else {
            cpv -= 0x10000u;
            w.push_back((uint16_t)(0xD800u + (cpv >> 10)));
            w.push_back((uint16_t)(0xDC00u + (cpv & 0x3FFu)));
        }
    }

    static int logged = 0;
    if (logged++ < 10)
        std::fprintf(stderr, "[shim] MultiByteToWideChar(cp=%u, cb=%d, cch=%d) = %zu caller=0x%llx\n",
                     cp, cb, cch, w.size(), (unsigned long long)cur_fn_va());

    if (!dst || cch == 0) { ret0(c, (uint64_t)w.size()); return; }   // 只问所需长度
    if ((size_t)cch < w.size()) { mew_set_last_error(122); ret0(c, 0); return; }  // INSUFFICIENT_BUFFER
    for (size_t i = 0; i < w.size(); ++i) mem_write<uint16_t>(c, dst + i * 2, w[i]);
    ret0(c, (uint64_t)w.size());
}
void shim_KERNEL32_lstrlenW(X64Ctx* c) {
    const uint16_t* p = (const uint16_t*)guest_ptr_from_ctx(c, arg0(c));
    size_t n = 0;
    while (p && p[n]) ++n;
    ret0(c, (uint64_t)n);
}

// ---------------- USER32（最小） ----------------
void shim_USER32_MessageBoxW(X64Ctx* c) {
    std::fprintf(stderr, "[shim] MessageBoxW: %s\n", guest_wstr(c, arg1(c)).c_str());
    ret0(c, 1);
}
void shim_USER32_GetSystemMetrics(X64Ctx* c) { mew_api_hit("GetSystemMetrics"); ret0(c, (uint32_t)arg0(c) == 0 ? 1920 : 1080); }
void shim_USER32_GetDesktopWindow(X64Ctx* c) { ret0(c, 1); }

// ---------------- CRT / 时间补充 ----------------
void shim_KERNEL32_GetSystemTimeAsFileTime(X64Ctx* c) {
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    // FILETIME: 100ns since 1601-01-01
    int64_t ft = ((int64_t)ts.tv_sec + 11644473600LL) * 10000000LL + ts.tv_nsec / 100;
    if (arg0(c)) { mem_write<uint32_t>(c, arg0(c), (uint32_t)ft); mem_write<uint32_t>(c, arg0(c) + 4, (uint32_t)(ft >> 32)); }
    ret0(c, 0);
}

void shim_KERNEL32_GetSystemTime(X64Ctx* c) { if (arg0(c)) std::memset(guest_ptr_from_ctx(c, arg0(c)), 0, 16); ret0(c, 0); }
void shim_KERNEL32_GetLocalTime(X64Ctx* c) { if (arg0(c)) std::memset(guest_ptr_from_ctx(c, arg0(c)), 0, 16); ret0(c, 0); }
void shim_KERNEL32_GetTimeZoneInformation(X64Ctx* c) { if (arg0(c)) std::memset(guest_ptr_from_ctx(c, arg0(c)), 0, 172); ret0(c, 0); }
void shim_KERNEL32_GetACP(X64Ctx* c) { ret0(c, 65001); }
void shim_KERNEL32_GetOEMCP(X64Ctx* c) { ret0(c, 65001); }
void shim_KERNEL32_GetCPInfo(X64Ctx* c) { ret0(c, 1); }
void shim_KERNEL32_GetStringTypeW(X64Ctx* c) { ret0(c, 0); }
void shim_KERNEL32_LCMapStringW(X64Ctx* c) { ret0(c, 0); }
void shim_KERNEL32_IsValidCodePage(X64Ctx* c) { ret0(c, 1); }
void shim_KERNEL32_IsValidLocale(X64Ctx* c) { ret0(c, 1); }
void shim_KERNEL32_GetUserDefaultLCID(X64Ctx* c) { ret0(c, 0x0409); }
void shim_KERNEL32_GetSystemDefaultLCID(X64Ctx* c) { ret0(c, 0x0409); }
void shim_KERNEL32_GetSystemTimePreciseAsFileTime(X64Ctx* c) { shim_KERNEL32_GetSystemTimeAsFileTime(c); }
void shim_KERNEL32_OutputDebugStringW(X64Ctx* c) {
    std::fprintf(stderr, "[game] %s\n", guest_wstr(c, arg0(c)).c_str());
    ret0(c, 0);
}
void shim_KERNEL32_TryEnterCriticalSection(X64Ctx* c) {
    shim_KERNEL32_EnterCriticalSection(c);
    ret0(c, 1);
}
// ---------------- 真线程 / 真事件（MEW_REAL_THREADS=1 开启） ----------------
// 背景（run 46061908947 的实测）：主线程在 0x140d1f7e4 上对镜像内 cv(0x1412f80a0)
// 反复 INFINITE 等待，而另一条路径在堆上的 cv(0x509355c0) 上反复唤醒 504 次——
// 两个对象永远不会相遇。根因是 CreateThread 一直是假句柄（ret0 0x1002），
// 没有任何 worker 线程能去满足那个等待。
// 这里按「每线程一份 X64Ctx」实现：4 MB 独立栈 + 4 KB 伪 TEB（gs:[0x30]=Self），
// 线程体 push 哨兵 0 后 dispatch_indirect(lpStartAddress)。
// 默认关闭（MEW_REAL_THREADS 未设时行为与以前完全一致），便于灰度与回归对照。
namespace {
bool real_threads() {
    static bool on = [] {
        const char* e = std::getenv("MEW_REAL_THREADS");
        return e && e[0] == '1';
    }();
    return on;
}

struct GuestThread {
    X64Ctx   ctx{};
    uint64_t entry = 0, param = 0;
    uint64_t handle = 0;        // v26：句柄（= g_threads 的 key），日志里标线程用
    uint64_t spawn_caller = 0;  // v26：CreateThread 的发起者（cur_fn_va）
    pthread_t tid{};
    // v116（纯观测）：宿主线程号（gettid）。std::clock() 是进程级的，只能说明「整个
    // 进程在算还是在等」；停摆判读需要「哪条线程在算」，靠 /proc/self/task/<tid>/stat
    // 的 utime/stime 才能分开。0 = 还没进线程体。
    long     lwpid = 0;
    bool     started = false, finished = false, joined = false;
    uint32_t exit_code = 0;
    // 线程结束必须「可等待」：WaitForSingleObject(线程句柄) 要能在限时内醒来并
    // 返回 WAIT_TIMEOUT，而不是无条件 pthread_join 把调用者钉死。
    // finished 的写方只有 guest_thread_main（正常返回）和 guest_thread_finish
    // （FreeLibraryAndExitThread / ExitThread），两处都要 notify_all。
    std::mutex mu;
    std::condition_variable cv;
    // v21 取证：线程自己更新，别的线程只读（只用于定位，不参与行为）。
    std::atomic<const char*> last_api{nullptr};   // 最后进入的 shim 名
    // v26b：最后一次进 shim 时所在的 guest 函数（cur_fn_va）。X64Ctx 没有 RIP 字段，
    // 所以用「函数入口 + 最后一次 API 调用」两件套替代「精确 PC」；对在 API 里转的
    // 线程（例如反复 HeapAlloc 的那条）足够定位，对整段不调 API 的线程配合 rsp 看。
    std::atomic<uint64_t> last_fn{0};
    std::atomic<int> in_cv{0};                    // 1 = 正卡在 condvar 等待里
    // v24：**主线程不走 guest_thread_main**（runner 直接在自己线程上
    // dispatch_indirect(..., &ctx)，见 mew_runner.cpp 290/377/441/500 行），
    // 所以它没有 GuestThread、g_self_t 恒空、快照也遍历不到它。停摆采样里那个
    // 线程恰恰就是主线程，这里给它一份独立记录，ctx_ptr 指向 runner 的 live ctx。
    X64Ctx* ctx_ptr = nullptr;
};

std::mutex g_thread_mu;
std::unordered_map<uint64_t, GuestThread*> g_threads;
// v21：全线程快照。只在「每 10 万次纯超时」时从 condvar 路径触发 —— 停摆期间这条
// 路径仍在跑（run 46212752101 停摆后 condwait 还涨到 83 万），而 ReadFile 已经停了，
// 所以这是唯一能覆盖停摆之后的取样点。每行给 rsp/rax/rcx：两次快照之间 rsp 变化
// 说明该线程在转，长期不变说明它卡住。ctx 是线程自己原地修改的，跨线程读有竞争，
// 但只用于定位，不参与任何行为。
extern GuestThread g_main_rec;   // 定义在下面（线程表之后），这里先用
// v25：SRW 独占持有者点名。SrwSlot/srw_table 定义在动作表之后，这里只前置声明。
void dump_srw_owners();
// v116（纯观测）：按 CV 地址 / 按线程累计等待账。
// 停摆判读缺的正是这一层：只知道「总共 162 万次 1ms 超时」不够，要知道是**哪条线程**
// 在**哪个 CV** 上把时间等掉了。超时那一侧按 slice_ms 精确计入（超时必然等满），
// 被唤醒那一侧也记 slice_ms 作为上界，两者分开统计，比率即「空转 vs 有效」。
struct MewCvWaitStat {
    unsigned long long n = 0;        // 进入等待的次数
    unsigned long long to = 0;       // 纯超时次数
    unsigned long long wait_ms = 0;  // 超时累计毫秒（真等满）
    unsigned long long sig_ms = 0;   // 被唤醒累计毫秒（上界）
};
std::mutex g_cvwait_mu;
std::unordered_map<unsigned long long, MewCvWaitStat> g_cvwait_per_cv;
std::unordered_map<unsigned long long, MewCvWaitStat> g_cvwait_per_thr;

void dump_cv_waits() {
    std::vector<std::pair<unsigned long long, MewCvWaitStat>> cvv, thv;
    {
        std::lock_guard<std::mutex> lk(g_cvwait_mu);
        cvv.assign(g_cvwait_per_cv.begin(), g_cvwait_per_cv.end());
        thv.assign(g_cvwait_per_thr.begin(), g_cvwait_per_thr.end());
    }
    auto byms = [](const std::pair<unsigned long long, MewCvWaitStat>& a,
                   const std::pair<unsigned long long, MewCvWaitStat>& b) {
        return (a.second.wait_ms + a.second.sig_ms) > (b.second.wait_ms + b.second.sig_ms);
    };
    std::sort(cvv.begin(), cvv.end(), byms);
    std::sort(thv.begin(), thv.end(), byms);
    std::fprintf(stderr, "[cvwait] per-cv distinct=%zu (top 8, by waited ms)\n", cvv.size());
    for (size_t i = 0; i < cvv.size() && i < 8; ++i) {
        const MewCvWaitStat& v = cvv[i].second;
        const unsigned long long tot = v.wait_ms + v.sig_ms;
        std::fprintf(stderr,
                     "[cvwait]   cv=0x%llx n=%llu to=%llu wait_ms=%llu sig_ms=%llu avg_ms=%.2f timeout_ratio=%.1f%%\n",
                     (unsigned long long)cvv[i].first, v.n, v.to, v.wait_ms, v.sig_ms,
                     v.n ? (double)tot / (double)v.n : 0.0,
                     v.n ? (100.0 * (double)v.to / (double)v.n) : 0.0);
    }
    std::fprintf(stderr, "[cvwait] per-thr distinct=%zu (0 = MAIN)\n", thv.size());
    for (size_t i = 0; i < thv.size() && i < 12; ++i) {
        const MewCvWaitStat& v = thv[i].second;
        const unsigned long long tot = v.wait_ms + v.sig_ms;
        std::fprintf(stderr,
                     "[cvwait]   thr=0x%llx n=%llu to=%llu wait_ms=%llu sig_ms=%llu avg_ms=%.2f timeout_ratio=%.1f%%\n",
                     (unsigned long long)thv[i].first, v.n, v.to, v.wait_ms, v.sig_ms,
                     v.n ? (double)tot / (double)v.n : 0.0,
                     v.n ? (100.0 * (double)v.to / (double)v.n) : 0.0);
    }
    std::fflush(stderr);
}

// v116（纯观测）：单线程累计 CPU 毫秒。宿主是 Linux，/proc/self/task/<gettid>/stat
// 的第 14/15 字段是该线程的 utime/stime（jiffies）。失败返回 -1，调用方跳过。
// 解析要点：comm 字段可能含空格和右括号，所以从最后一个 ')' 之后开始数；
// 之后的 token[0] 是 state（字母），token[11]/token[12] 才是 utime/stime。
double mew_task_cpu_ms(long lwpid) {
    if (lwpid <= 0) return -1.0;
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/self/task/%ld/stat", lwpid);
    FILE* f = std::fopen(path, "r");
    if (!f) return -1.0;
    char buf[1024];
    const size_t n = std::fread(buf, 1, sizeof(buf) - 1, f);
    std::fclose(f);
    if (n == 0) return -1.0;
    buf[n] = 0;
    char* rp = std::strrchr(buf, ')');
    if (!rp) return -1.0;
    char* save = nullptr;
    char* tok = ::strtok_r(rp + 1, " ", &save);
    int i = 0;
    unsigned long long ut = 0, st = 0;
    while (tok) {
        if (i == 11) {
            ut = std::strtoull(tok, nullptr, 10);
        } else if (i == 12) {
            st = std::strtoull(tok, nullptr, 10);
            break;
        }
        tok = ::strtok_r(nullptr, " ", &save);
        ++i;
    }
    const long hz = sysconf(_SC_CLK_TCK);
    const double per = (hz > 0) ? (1000.0 / (double)hz) : 10.0;
    return (double)(ut + st) * per;
}

void dump_threads_snapshot(const char* why) {
    std::fprintf(stderr, "[threads] snapshot (%s) count=%zu (含 main)\n", why ? why : "?", g_threads.size());
    // v114（纯观测）：进程累计 CPU 与两次快照之间的利用率。
    // 停摆期间如果 util 接近 0，说明所有线程都在等（同步问题）；util 高则是有线程在算
    // （解释器/hook 太慢）。clock() 在 glibc 上是 CLOCKS_PER_SEC=1e6 的进程级 CPU 时间。
    {
        static double s_prev_cpu = -1.0;
        static unsigned long long s_prev_t = 0;
        const double cpu = (double)std::clock() * 1000.0 / (double)CLOCKS_PER_SEC;
        const unsigned long long nw = mew_now_ms();
        const double dcpu = (s_prev_cpu >= 0.0) ? (cpu - s_prev_cpu) : 0.0;
        const unsigned long long dt = s_prev_t ? (nw - s_prev_t) : 0ull;
        const double util = (dt && s_prev_cpu >= 0.0) ? (100.0 * dcpu / (double)dt) : 0.0;
        std::fprintf(stderr, "[threads]   CPU cpu=%.0fms dcpu=%.0fms dt=%llums util=%.1f%%\n",
                     cpu, dcpu, dt, util);
        s_prev_cpu = cpu;
        s_prev_t = nw;
    }
    // v116（纯观测）：每线程 CPU。进程级 util 只说明「整个进程在算/在等」，
    // 停摆判读要的是「谁在算」——主线程 in_cv=1 但 util 高，就说明等待垫片在空转；
    // 某条 guest 线程 util 接近 100% 而 main 接近 0，说明真正在算的是它。
    {
        static std::unordered_map<unsigned long long, double> s_prev_thr;
        static unsigned long long s_prev_thr_t = 0;
        const unsigned long long nw2 = mew_now_ms();
        const unsigned long long dt2 = s_prev_thr_t ? (nw2 - s_prev_thr_t) : 0ull;
        s_prev_thr_t = nw2;
        auto emit_cpu = [&](unsigned long long key, const char* tag, long lwpid) {
            const double cur = mew_task_cpu_ms(lwpid);
            if (cur < 0.0) {
                std::fprintf(stderr, "[threads]   CPU %s lwpid=%ld cpu=(unreadable)\n", tag, lwpid);
                return;
            }
            auto it = s_prev_thr.find(key);
            const bool had = it != s_prev_thr.end();
            const double dc = had ? (cur - it->second) : 0.0;
            const double u = (had && dt2) ? (100.0 * dc / (double)dt2) : 0.0;
            std::fprintf(stderr,
                         "[threads]   CPU %s lwpid=%ld cpu=%.1fms dcpu=%.1fms util=%.1f%%\n",
                         tag, lwpid, cur, dc, u);
            s_prev_thr[key] = cur;
        };
        emit_cpu(0xf000000000000001ull, "MAIN", g_main_rec.lwpid);
        for (auto& kv : g_threads) {
            GuestThread* t = kv.second;
            if (!t) continue;
            char tag[48];
            std::snprintf(tag, sizeof(tag), "h=0x%llx", (unsigned long long)kv.first);
            emit_cpu(kv.first, tag, t->lwpid);
        }
    }
    {
        GuestThread* m = &g_main_rec;
        X64Ctx* c = m->ctx_ptr;
        std::fprintf(stderr,
                     "[threads]   MAIN started=%d in_cv=%d last_api=%s fn=0x%llx rsp=0x%llx rax=0x%llx rcx=0x%llx\n",
                     m->started ? 1 : 0, m->in_cv.load(std::memory_order_relaxed),
                     m->last_api.load(std::memory_order_relaxed) ? m->last_api.load(std::memory_order_relaxed) : "-",
                     (unsigned long long)m->last_fn.load(std::memory_order_relaxed),
                     c ? (unsigned long long)c->rsp : 0ULL,
                     c ? (unsigned long long)c->rax : 0ULL,
                     c ? (unsigned long long)c->rcx : 0ULL);
    }
    for (auto& kv : g_threads) {
        GuestThread* t = kv.second;
        if (!t) continue;
        std::fprintf(stderr,
                     "[threads]   h=0x%llx started=%d finished=%d in_cv=%d last_api=%s "
                     "fn=0x%llx rsp=0x%llx rax=0x%llx rcx=0x%llx rdx=0x%llx\n",
                     (unsigned long long)kv.first, t->started ? 1 : 0, t->finished ? 1 : 0,
                     t->in_cv.load(std::memory_order_relaxed),
                     t->last_api.load(std::memory_order_relaxed) ? t->last_api.load(std::memory_order_relaxed) : "-",
                     (unsigned long long)t->last_fn.load(std::memory_order_relaxed),
                     t->ctx_ptr ? (unsigned long long)t->ctx_ptr->rsp : 0ULL,
                     t->ctx_ptr ? (unsigned long long)t->ctx_ptr->rax : 0ULL,
                     t->ctx_ptr ? (unsigned long long)t->ctx_ptr->rcx : 0ULL,
                     t->ctx_ptr ? (unsigned long long)t->ctx_ptr->rdx : 0ULL);
        if (!t->finished) {
            // v26：std::thread 的 packet = {对象, &done}。obj->vtable[0x10]() 返回后
            // 才写 done=1，所以 done 还是 0 就说明那个 run() 没回来。
            // run 46222834190：这里曾把整个进程打死（signal=11 fault=0x441f0f000000，
            // 崩在 shim_KERNEL32_SleepConditionVariableSRW+0xf80 = 本函数内）。
            // 两处裸 memcpy 读 t->param，而原先对 p8/p0 的守卫是
            // `p8 >= 0x10000 && p8 < 0x800000000000` —— 任何垃圾指针都在这区间里，
            // 于是 `memcpy(&b, p8, 1)` 直接 SIGSEGV（fault 就等于那个 p8）。
            // 改用 guest_mapped()：它同时认 guest 堆池、镜像区间，并回落 host 页表。
            if (t->entry == 0x140d4e9ccull && t->param && guest_mapped(t->param, 16)) {
                uint64_t p0 = 0, p8 = 0;
                std::memcpy(&p0, (const void*)(uintptr_t)t->param, 8);
                std::memcpy(&p8, (const void*)(uintptr_t)(t->param + 8), 8);
                int flag = -1;
                if (guest_mapped(p8, 1)) {
                    unsigned char b = 0;
                    std::memcpy(&b, (const void*)(uintptr_t)p8, 1);
                    flag = (int)b;
                }
                uint64_t inner = 0, vt = 0;
                if (p0 && guest_mapped(p0 + 0x38, 8))
                    std::memcpy(&inner, (const void*)(uintptr_t)(p0 + 0x38), 8);
                if (inner && guest_mapped(inner, 8))
                    std::memcpy(&vt, (const void*)(uintptr_t)inner, 8);
                std::fprintf(stderr,
                             "[threads]   PKT h=0x%llx param=0x%llx p0=0x%llx p8=0x%llx done=%d "
                             "inner=0x%llx vt=0x%llx\n",
                             (unsigned long long)kv.first, (unsigned long long)t->param,
                             (unsigned long long)p0, (unsigned long long)p8, flag,
                             (unsigned long long)inner, (unsigned long long)vt);
            }
            // mew_stack_scan 自己不做映射检查（header 里对 rsp 直接裸 memcpy 48 个
            // 8 字节），扫别的线程的栈有越界风险，这里先挡一道。
            if (t->ctx_ptr && guest_mapped(t->ctx_ptr->rsp, 48 * 8))
                mew_stack_scan("thr", t->ctx_ptr->rsp, 48);
            else if (t->ctx_ptr)
                std::fprintf(stderr, "[stack] thr rsp=0x%llx: (unmapped, skipped)\n",
                             (unsigned long long)t->ctx_ptr->rsp);
        }
    }
    dump_cv_waits();   // v116：哪条线程在哪个 CV 上等掉了时间
    dump_srw_owners();
    std::fflush(stderr);
}

uint64_t g_next_thread_handle = 0x2001;
thread_local GuestThread* g_self_t = nullptr;
GuestThread g_main_rec;   // 主线程专用记录（runner 线程上跑 guest 入口）

void mew_note_api_hit(const char* name) {
    if (!g_self_t) {
        // 第一次在主线程上进入任何 shim：认领这份记录，并记住 runner 的 live ctx
        g_self_t = &g_main_rec;
        g_main_rec.lwpid = (long)syscall(SYS_gettid);   // v116：主线程 CPU
        g_main_rec.ctx_ptr = cur_ctx_ptr();
        g_main_rec.started = 1;
    }
    g_self_t->last_api.store(name, std::memory_order_relaxed);
    g_self_t->last_fn.store(cur_fn_va(), std::memory_order_relaxed);
}

// 等价的 init_guest_thread_ctx（垫片侧只有 mem_bias，没有 GuestImage）
bool init_thread_ctx(X64Ctx* ctx, uint64_t mem_bias, const X64Ctx* parent) {
    constexpr size_t kStack = 4 * 1024 * 1024;
    void* stack = mmap(nullptr, kStack, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (stack == MAP_FAILED) return false;
    void* teb = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (teb == MAP_FAILED) return false;
    std::memset(ctx, 0, sizeof(*ctx));
    std::memset(teb, 0, 4096);
    ctx->mem_bias = mem_bias;
    const uint64_t host_top = ((uint64_t)(uintptr_t)stack + kStack - 0x100) & ~0xFULL;
    ctx->rsp = (uint64_t)((int64_t)host_top - (int64_t)mem_bias);
    ctx->gs_base = (uint64_t)((int64_t)(uintptr_t)teb - (int64_t)mem_bias);
    ctx->fs_base = ctx->gs_base;
    *reinterpret_cast<uint64_t*>(reinterpret_cast<char*>(teb) + 0x30) = ctx->gs_base;
    // 伪 TEB 的两格必须从父线程继承，否则 worker 线程上 gs:[0x58]/gs:[0x60] 读 0。
    // 实测（run 46145562592，4,848 行起 16 条 [SAFE]）：worker 线程入口
    // 0x140d6f5d8 里
    //     mov rax, gs:[0x60]        ; TEB.ProcessEnvironmentBlock → 0
    //     mov rcx,[rax+0x20]        ; [SAFE] read addr=0x20 size=8
    //     cmp dword [rcx+0x8],0     ; [SAFE] read addr=0x8  size=4
    // 主线程的 PEB / TLS slots 是 mew_runner 的 setup_peb/setup_tls 建的，
    // 新建线程没人建，所以这里从调用者（父线程）的 TEB 抄两份：
    //   0x58 = ThreadLocalStoragePointer（模块 TLS 槽数组，进程级共享）
    //   0x60 = ProcessEnvironmentBlock
    if (parent && parent->gs_base) {
        X64Ctx* pc = const_cast<X64Ctx*>(parent);
        const uint64_t tls_slots = mem_read<uint64_t>(pc, parent->gs_base + 0x58);
        const uint64_t peb       = mem_read<uint64_t>(pc, parent->gs_base + 0x60);
        char* tp = reinterpret_cast<char*>(teb);
        *reinterpret_cast<uint64_t*>(tp + 0x58) = tls_slots;
        *reinterpret_cast<uint64_t*>(tp + 0x60) = peb;
        std::fprintf(stderr, "[thread] 伪 TEB 继承 slots=0x%llx peb=0x%llx\n",
                     (unsigned long long)tls_slots, (unsigned long long)peb);
    }
    register_guest_range(ctx->gs_base, 4096);
    register_guest_range((uint64_t)((int64_t)(uintptr_t)stack - (int64_t)mem_bias), kStack);
    return true;
}

void* guest_thread_main(void* arg) {
    g_mew_api_hit_hook = &mew_note_api_hit;
    GuestThread* t = static_cast<GuestThread*>(arg);
    t->lwpid = (long)syscall(SYS_gettid);   // v116：每线程 CPU 的 key
    g_self_t = t;              // v21：让 mew_note_api_hit 找到本线程
    t->ctx_ptr = &t->ctx;      // v24：快照统一从 ctx_ptr 取寄存器
    cur_ctx_ptr() = &t->ctx;
    cur_fn_va() = t->entry;
    // 压哨兵：被调函数的 ret 会弹到 0，lifter 于是直接返回宿主
    t->ctx.rsp -= 8;
    mem_write<uint64_t>(&t->ctx, t->ctx.rsp, 0);
    t->ctx.rcx = t->param;   // lpParameter
    dispatch_indirect(t->entry, &t->ctx);
    t->exit_code = (uint32_t)t->ctx.rax;
    {
        std::lock_guard<std::mutex> lk(t->mu);
        t->finished = true;
    }
    t->cv.notify_all();
    return nullptr;
}

GuestThread* find_thread(uint64_t h) {
    std::lock_guard<std::mutex> lk(g_thread_mu);
    auto it = g_threads.find(h);
    return it == g_threads.end() ? nullptr : it->second;
}

bool is_guest_worker_thread() {
    const pthread_t self = pthread_self();
    std::lock_guard<std::mutex> lk(g_thread_mu);
    for (const auto& kv : g_threads)
        if (kv.second && kv.second->started && pthread_equal(kv.second->tid, self)) return true;
    return false;
}

// 结束当前 guest 线程的**唯一正确原语**。
// 背景（run 46159179391）：ExitThread / FreeLibraryAndExitThread 都是
// __declspec(noreturn)，垫片让它们「返回」以后，客代码必然掉进 MSVC 在 noreturn
// 调用点后面铺的 int3，运行时回退两帧落回线程入口，接着走进 CRT 的 exit(0)，
// 于是**一个 worker 线程正常结束就把整个进程收掉了**——主线程根本没机会走到
// initGraphics。这里必须真的终止线程。
// 不能直接 pthread_exit：GuestThread 的 finished/exit_code 本来是 guest_thread_main
// 的职责，跳过它们会让 WaitForSingleObject(该句柄) 永远等不到。
[[noreturn]] void guest_thread_finish(uint32_t code) {
    GuestThread* self = nullptr;
    {
        const pthread_t me = pthread_self();
        std::lock_guard<std::mutex> lk(g_thread_mu);
        for (const auto& kv : g_threads) {
            if (kv.second && kv.second->started && pthread_equal(kv.second->tid, me)) {
                self = kv.second;
                break;
            }
        }
    }
    if (self) {
        self->exit_code = code;
        {
            std::lock_guard<std::mutex> lk(self->mu);
            self->finished = true;
        }
        self->cv.notify_all();
    }
    pthread_exit(nullptr);
}

// ---- 事件：真 condvar，让跨线程信号真的能叫醒等待方 ----
struct GuestEvent {
    std::mutex mu;
    std::condition_variable cv;
    bool manual = false;
    bool signaled = false;
};
std::mutex g_event_mu;
std::unordered_map<uint64_t, GuestEvent*> g_events;
uint64_t g_next_event_handle = 0x1001;

GuestEvent* find_event(uint64_t h) {
    std::lock_guard<std::mutex> lk(g_event_mu);
    auto it = g_events.find(h);
    return it == g_events.end() ? nullptr : it->second;
}
}  // namespace

void shim_KERNEL32_CreateEventW(X64Ctx* c) { mew_api_hit("CreateEventW");
    if (!real_threads()) { ret0(c, 0x1001); return; }
    GuestEvent* e = new GuestEvent();
    e->manual = arg1(c) != 0;              // bManualReset
    e->signaled = arg2(c) != 0;            // bInitialState
    uint64_t h;
    {
        std::lock_guard<std::mutex> lk(g_event_mu);
        h = g_next_event_handle++;
        g_events[h] = e;
    }
    ret0(c, h);
}
void shim_KERNEL32_CreateEventA(X64Ctx* c) { shim_KERNEL32_CreateEventW(c); }

void shim_KERNEL32_SetEvent(X64Ctx* c) {
    if (real_threads()) {
        if (GuestEvent* e = find_event(arg0(c))) {
            std::lock_guard<std::mutex> lk(e->mu);
            e->signaled = true;
            e->cv.notify_all();
        }
    }
    ret0(c, 1);
}
void shim_KERNEL32_ResetEvent(X64Ctx* c) {
    if (real_threads()) {
        if (GuestEvent* e = find_event(arg0(c))) {
            std::lock_guard<std::mutex> lk(e->mu);
            e->signaled = false;
        }
    }
    ret0(c, 1);
}

void shim_KERNEL32_WaitForSingleObject(X64Ctx* c) { mew_api_hit("WaitForSingleObject");
    if (!real_threads()) { ret0(c, 0); return; }
    const uint64_t h = arg0(c);
    const uint32_t ms = (uint32_t)arg1(c);
    // 线程句柄：必须尊重 ms（这里是旧实现的一个独立 bug）。
    // 旧代码无条件 pthread_join，等于把 WaitForSingleObject(h, 0) 变成「无限等」：
    // 引擎只要拿 0 超时轮询某个 worker 是否结束，主线程就钉在 join 上，既不进
    // SleepConditionVariableSRW（[condwait] 不再涨），也不走 [cond-DEADLOCK]
    // （那不是 CV 路径），日志形态和「主线程在 CV 上白等」一模一样，无法区分。
    // Windows 契约：限时等到点返回 WAIT_TIMEOUT(258)，只有 INFINITE 才真阻塞。
    if (GuestThread* t = find_thread(h)) {          // 线程句柄 -> 可限时等待
        if (t->started) {
            const bool ms_inf = (ms == 0xFFFFFFFFu);
            // 两条打印都必须限量：0 超时轮询会在 600 秒里跑几十万次，
            // 无限打印会把 runner.err 重新灌成 GB 级（run 46169415454 的教训）。
            static unsigned long long wt_inf = 0, wt_to = 0;
            {
                std::unique_lock<std::mutex> lk(t->mu);
                if (ms_inf) {
                    if (wt_inf++ < 8)
                        std::fprintf(stderr,
                                     "[wait-thread] handle=0x%llx ms=INFINITE enter finished=%d caller=0x%llx\n",
                                     (unsigned long long)h, (int)t->finished,
                                     (unsigned long long)cur_fn_va());
                    t->cv.wait(lk, [&] { return t->finished; });
                } else if (!t->cv.wait_for(lk, std::chrono::milliseconds(ms),
                                           [&] { return t->finished; })) {
                    if (wt_to < 8 || (wt_to % 100000ull) == 0)
                        std::fprintf(stderr,
                                     "[wait-thread] handle=0x%llx ms=%u -> WAIT_TIMEOUT(258) n=%llu caller=0x%llx\n",
                                     (unsigned long long)h, ms, wt_to,
                                     (unsigned long long)cur_fn_va());
                    wt_to++;
                    ret0(c, 258);                        // WAIT_TIMEOUT
                    return;
                }
            }
            // 只允许一个等待者收尸，且在锁下认领，避免两个线程同时 pthread_join。
            bool need_join = false;
            {
                std::lock_guard<std::mutex> lk(t->mu);
                if (!t->joined) { t->joined = true; need_join = true; }
            }
            if (need_join) pthread_join(t->tid, nullptr);   // 已 finished，只收尸不阻塞
        }
        ret0(c, 0);                                  // WAIT_OBJECT_0
        return;
    }
    if (GuestEvent* e = find_event(h)) {             // 事件句柄 -> 等信号
        std::unique_lock<std::mutex> lk(e->mu);
        if (ms == 0xFFFFFFFFu) e->cv.wait(lk, [&] { return e->signaled; });
        else e->cv.wait_for(lk, std::chrono::milliseconds(ms), [&] { return e->signaled; });
        const bool was = e->signaled;
        if (was && !e->manual) e->signaled = false;  // auto-reset
        ret0(c, was ? 0u : 258u);                    // WAIT_OBJECT_0 / WAIT_TIMEOUT
        return;
    }
    ret0(c, 0);
}
void shim_KERNEL32_WaitForMultipleObjects(X64Ctx* c) { mew_api_hit("WaitForMultipleObjects");
    // 这个垫片恒回 WAIT_OBJECT_0 且不看 count/ms；先把它是否被调用、被调多少次
    // 记下来（前 8 次留痕），否则「谁在等一堆句柄」永远不可见。
    static int logged = 0;
    if (logged < 8) {
        logged++;
        std::fprintf(stderr, "[shim] WaitForMultipleObjects(count=%llu ms=%u) -> WAIT_OBJECT_0 (stub) caller=0x%llx\n",
                     (unsigned long long)arg0(c), (unsigned)arg1(c),
                     (unsigned long long)cur_fn_va());
    }
    ret0(c, 0);
}

void shim_KERNEL32_CreateThread(X64Ctx* c) { mew_api_hit("CreateThread");
    {
        static int ct_logged = 0;
        if (ct_logged++ < 20)
            std::fprintf(stderr, "[thr] CreateThread #%d entry=0x%llx param=0x%llx flags=0x%x real_threads=%d\n",
                         ct_logged, (unsigned long long)arg2(c), (unsigned long long)arg3(c),
                         (unsigned)arg4(c), (int)real_threads());
    }
    if (!real_threads()) { ret0(c, 0x1002); return; }
    const uint64_t entry = arg2(c);                  // lpStartAddress
    const uint64_t param = arg3(c);                  // lpParameter
    const uint64_t tid_out = arg5(c);
    if (!entry) { ret0(c, 0); return; }
    GuestThread* t = new GuestThread();
    if (!init_thread_ctx(&t->ctx, c->mem_bias, c)) { delete t; ret0(c, 0); return; }
    t->entry = entry;
    t->param = param;
    uint64_t h;
    {
        std::lock_guard<std::mutex> lk(g_thread_mu);
        h = g_next_thread_handle++;
        g_threads[h] = t;
    }
    if (pthread_create(&t->tid, nullptr, guest_thread_main, t) != 0) {
        std::lock_guard<std::mutex> lk(g_thread_mu);
        g_threads.erase(h);
        delete t;
        ret0(c, 0);
        return;
    }
    t->started = true;
    t->handle = (uint64_t)h;
    dump_threads_once("after pthread_create");
    t->spawn_caller = cur_fn_va();
    std::fprintf(stderr, "[thread] CreateThread entry=0x%llx param=0x%llx handle=0x%llx caller=0x%llx\n",
                 (unsigned long long)entry, (unsigned long long)param, (unsigned long long)h,
                 (unsigned long long)t->spawn_caller);
    if (tid_out) mem_write<uint32_t>(c, tid_out, (uint32_t)h);
    ret0(c, h);
}
void shim_KERNEL32_GetExitCodeThread(X64Ctx* c) {
    uint32_t code = 0;
    if (real_threads()) {
        if (GuestThread* t = find_thread(arg0(c))) code = t->exit_code;
    }
    if (arg1(c)) mem_write<uint32_t>(c, arg1(c), code);
    ret0(c, 1);
}
void shim_KERNEL32_SetThreadPriority(X64Ctx* c) { ret0(c, 1); }
void shim_KERNEL32_SwitchToThread(X64Ctx* c) { ret0(c, 1); }
void shim_KERNEL32_GetCurrentThread(X64Ctx* c) { ret0(c, 1); }
void shim_KERNEL32_GetCurrentProcess(X64Ctx* c) { ret0(c, 2); }
void shim_KERNEL32_CreateMutexW(X64Ctx* c) { ret0(c, 0x1003); }
void shim_KERNEL32_ReleaseMutex(X64Ctx* c) { ret0(c, 1); }
void shim_KERNEL32_SetEndOfFile(X64Ctx* c) { ret0(c, 1); }
void shim_KERNEL32_GetFileAttributesW(X64Ctx* c) {
    mew_api_hit("GetFileAttributesW");
    const std::string raw  = guest_wstr(c, arg0(c));
    const std::string path = host_path_from_guest(c, arg0(c));
    struct stat st;
    if (!raw.empty() && !path.empty() && ::stat(path.c_str(), &st) == 0) {
        // 目录必须报 FILE_ATTRIBUTE_DIRECTORY(0x10)：以前只用 fopen 判「能不能打开」，
        // 目录会被报成 MISSING，于是 create_directories 永远认为目录建不出来。
        const uint32_t attr = S_ISDIR(st.st_mode) ? 0x10u : 0x80u;
        // 封顶：create_directories 会反复查同一路径，逐条打会把 runner.err 冲爆
        // （上一轮真线程轮才 635 KB，这里放开就没边了）。24 条足够看出第一段行为。
        static int traced = 0;
        if (traced++ < 24)
            std::fprintf(stderr, "[shim] GetFileAttributesW(\"%s\")=0x%x\n", path.c_str(), attr);
        ret0(c, attr);
        return;
    }
    mew_set_last_error(raw.empty() ? 3u : 2u);   // 3=PATH_NOT_FOUND / 2=FILE_NOT_FOUND
    ret0(c, (uint32_t)-1);
}
void shim_KERNEL32_GetCurrentDirectoryW(X64Ctx* c) {
    // GetCurrentDirectoryW(nBufferLength, lpBuffer)：返回写入的字符数（不含 NUL），
    // **返回 0 就是失败**。以前这里直接 ret0(c, 0)，等于对所有人宣称"拿不到当前目录"。
    // MSVC 的 std::filesystem::current_path / absolute 一旦拿到 0 就用 GetLastError()
    // 造 error_code，上游 create_directories 于是抛
    //   filesystem_error("create_directories: unknown error")
    // —— 这是那条异常唯一还没有解释的一环（FormatMessageW 只被调过一次，且 id=0，
    // 说明 MSVC 走的是 generic category，不是 Win32 错误码）。
    // 宿主侧所有 guest 相对路径都落在进程 CWD 下，host_path_from_guest 也把 "C:\" 映射成
    // "./"，所以这里统一回报根目录 "C:\"：与映射完全一致。
    const uint32_t cap = (uint32_t)arg0(c);
    const uint64_t buf = arg1(c);
    static int traced = 0;
    if (traced++ < 8)
        std::fprintf(stderr, "[shim] GetCurrentDirectoryW(cap=%u) -> \"C:\\\\\" caller=0x%llx\n",
                     cap, (unsigned long long)cur_fn_va());
    if (cap < 4) { ret0(c, 4); return; }   // 缓冲区不足：返回所需长度（含 NUL），不写
    if (buf) {
        mem_write<uint16_t>(c, buf + 0, (uint16_t)'C');
        mem_write<uint16_t>(c, buf + 2, (uint16_t)':');
        mem_write<uint16_t>(c, buf + 4, (uint16_t)'\\');
        mem_write<uint16_t>(c, buf + 6, (uint16_t)0);
    }
    ret0(c, 3);
}
void shim_KERNEL32_SetCurrentDirectoryW(X64Ctx* c) { ret0(c, 1); }
// 逐级 mkdir（含中间目录）。
// 为什么不能只调一次 ::mkdir：MSVC 的 create_directories 确实自己会递归，但它拆
// 路径用的是 **Windows 语义**，而我们 host_path_from_guest 把 "C:\Users\x\AppData
// \Roaming\Mewgenics" 压成了相对路径 "Users/x/AppData/Roaming/Mewgenics"（去盘符
// + 去前导斜杠 + 挂到 MEW_DATA_DIR 下，而 workflow 里 MEW_DATA_DIR 根本没设，默认
// "."）。于是第一层 "Users" 在宿主上并不存在，单次 mkdir 直接 ENOENT —— 修好的
// 垫片又会以同样的 filesystem_error 回到原点。这里自己把中间层补出来。
// 返回 true 只代表「每一级都建成功或已存在」，最终仍由调用方 stat 复核是不是目录。
static bool mew_mkpath(const std::string& path) {
    const bool abs = !path.empty() && path[0] == '/';
    std::string cur = abs ? "/" : "";
    size_t i = abs ? 1 : 0;
    for (;;) {
        const size_t nxt = path.find('/', i);
        const std::string seg =
            path.substr(i, nxt == std::string::npos ? std::string::npos : nxt - i);
        if (!seg.empty() && seg != ".") {
            if (seg == "..") {
                // 不建也不跳：host_path_from_guest 只剥前导点，正常情况下不会产生
                // ".."；真出现时按字面拼进去交给 mkdir 判失败，比静默走偏安全。
            } else {
                if (!cur.empty() && cur.back() != '/') cur += '/';
                cur += seg;
                if (::mkdir(cur.c_str(), 0777) != 0 && errno != EEXIST) return false;
            }
        }
        if (nxt == std::string::npos) break;
        i = nxt + 1;
    }
    return !cur.empty();
}

void shim_KERNEL32_CreateDirectoryW(X64Ctx* c) {
    mew_api_hit("CreateDirectoryW");
    const std::string path = host_path_from_guest(c, arg0(c));
    if (path.empty()) { ret0(c, 0); return; }
    // 必须真的落盘：std::filesystem::create_directories 建完会**再查一遍**是否
    // 存在，如果这里只返回 1 而不创建，第二次查询仍是「不存在」，MSVC 就抛
    //   filesystem_error("create_directories: unknown error")
    // 实测 run 46079343652 的 [cxx-eh] #2，throw_pc=0x14023e254，
    // handler=0x140d4014c —— 那就是引擎在建存档/配置目录时炸掉的。
    const bool built = mew_mkpath(path);
    // 建完必须**再 stat 复核一次是不是目录**：mkdir 返回 EEXIST 也可能是同名文件，
    // 那种情况下 create_directories 仍然会判失败，我们这里就得如实报 0。
    struct stat st;
    if (built && ::stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
        static int traced = 0;
        if (traced++ < 24)
            std::fprintf(stderr, "[shim] CreateDirectoryW(guest=\"%s\" host=\"%s\") -> ok\n",
                         guest_wstr(c, arg0(c)).c_str(), path.c_str());
        ret0(c, 1);
        return;
    }
    // 失败时必须把 last error 写对：MSVC 的 __std_fs_create_directory 是
    // 「GetLastError() → __std_win_error → error_code」这条路，last error 为 0
    // 就会翻成 error_code(0, system_category())，what() 里只剩 "unknown error"。
    uint32_t winerr = 5;                       // ERROR_ACCESS_DENIED
    if (errno == EEXIST) winerr = 183;         // ERROR_ALREADY_EXISTS
    else if (errno == ENOENT) winerr = 3;      // ERROR_PATH_NOT_FOUND
    else if (errno == ENOSPC) winerr = 112;    // ERROR_DISK_FULL
    mew_set_last_error(winerr);
    std::fprintf(stderr, "[shim] CreateDirectoryW(guest=\"%s\" host=\"%s\") 失败 errno=%d winerr=%u\n",
                 guest_wstr(c, arg0(c)).c_str(), path.c_str(), errno, winerr);
    ret0(c, 0);
}
void shim_KERNEL32_DeleteFileW(X64Ctx* c) { ret0(c, 1); }
namespace {
// ---- 目录枚举（FindFirstFileW / FindNextFileW / FindClose）----
// 为什么必须真实现：这三个以前是「返回 INVALID / FALSE」的静默桩，
// 引擎扫 saves/、找 *.gpak、列 audio/music/*.ogg 全都会拿到空列表，
// 然后在上游报一个和真实原因毫无关系的错（和 GetFileAttributesExW 同一个病：
// 返回值说"失败"，但从来没让它成功过）。
struct FindState {
    DIR* dir = nullptr;
    std::string dirpath;
    std::string pattern;
};

// Windows 通配匹配：大小写不敏感，支持 * 和 ?
static bool win_wild_match(const char* pat, const char* name) {
    while (*pat) {
        if (*pat == '*') {
            ++pat;
            if (!*pat) return true;
            for (const char* s = name;; ++s) {
                if (win_wild_match(pat, s)) return true;
                if (!*s) return false;
            }
        } else if (*pat == '?') {
            if (!*name) return false;
            ++pat; ++name;
        } else {
            if (!*name) return false;
            if (std::tolower((unsigned char)*pat) != std::tolower((unsigned char)*name)) return false;
            ++pat; ++name;
        }
    }
    return *name == 0;
}

// 填 WIN32_FIND_DATAW（x64 布局，592 字节）
//   +0   dwFileAttributes      DWORD
//   +4   ftCreationTime        FILETIME
//   +12  ftLastAccessTime      FILETIME
//   +20  ftLastWriteTime       FILETIME
//   +28  nFileSizeHigh         DWORD
//   +32  nFileSizeLow          DWORD
//   +36  dwReserved0           DWORD
//   +40  dwReserved1           DWORD
//   +44  cFileName             WCHAR[260]
//   +564 cAlternateFileName    WCHAR[14]
static void fill_find_data(X64Ctx* c, uint64_t out, const std::string& name, const struct stat& st) {
    if (!out) return;
    const uint32_t attr = S_ISDIR(st.st_mode) ? 0x10u : 0x80u;
    const uint64_t ft = ((uint64_t)st.st_mtime + 11644473600ULL) * 10000000ULL;
    const uint64_t at = ((uint64_t)st.st_atime + 11644473600ULL) * 10000000ULL;
    const uint64_t sz = (uint64_t)st.st_size;
    mem_write<uint32_t>(c, out + 0,  attr);
    mem_write<uint32_t>(c, out + 4,  (uint32_t)(ft & 0xFFFFFFFFu));
    mem_write<uint32_t>(c, out + 8,  (uint32_t)(ft >> 32));
    mem_write<uint32_t>(c, out + 12, (uint32_t)(at & 0xFFFFFFFFu));
    mem_write<uint32_t>(c, out + 16, (uint32_t)(at >> 32));
    mem_write<uint32_t>(c, out + 20, (uint32_t)(ft & 0xFFFFFFFFu));
    mem_write<uint32_t>(c, out + 24, (uint32_t)(ft >> 32));
    mem_write<uint32_t>(c, out + 28, (uint32_t)(sz >> 32));
    mem_write<uint32_t>(c, out + 32, (uint32_t)(sz & 0xFFFFFFFFu));
    mem_write<uint32_t>(c, out + 36, 0);   // dwReserved0（重解析点/符号链接标志）
    mem_write<uint32_t>(c, out + 40, 0);   // dwReserved1
    if (guest_mapped(out + 44, 520)) {
        uint16_t* p = (uint16_t*)guest_ptr_from_ctx(c, out + 44);
        std::memset(p, 0, 520);
        size_t i = 0;
        for (; i < 259 && i < name.size(); ++i) p[i] = (uint16_t)(unsigned char)name[i];
        p[i] = 0;
    }
    if (guest_mapped(out + 564, 28))
        std::memset(guest_ptr_from_ctx(c, out + 564), 0, 28);   // 8.3 名留空
}

// 从当前游标继续找下一个匹配项；成功则填 out 并返回 true
static bool find_take_next(X64Ctx* c, FindState* fs, uint64_t out) {
    if (!fs || !fs->dir || !out) return false;
    for (;;) {
        struct dirent* de = ::readdir(fs->dir);
        if (!de) return false;
        const std::string nm = de->d_name;
        if (nm == "." || nm == "..") continue;           // Windows 不返回这两个
        if (!win_wild_match(fs->pattern.c_str(), nm.c_str())) continue;
        const std::string full = fs->dirpath + "/" + nm;
        struct stat st;
        if (::stat(full.c_str(), &st) != 0) continue;
        fill_find_data(c, out, nm, st);
        return true;
    }
}
}  // namespace

void shim_KERNEL32_FindFirstFileW(X64Ctx* c) {
    const std::string full = host_path_from_guest(c, arg0(c));
    const uint64_t out = arg1(c);
    // 拆成「目录 + 通配模式」，最后一个 '/' 处切开
    std::string dir = ".";
    std::string pat = "*";
    const size_t slash = full.find_last_of('/');
    if (slash != std::string::npos) {
        dir = full.substr(0, slash);
        pat = full.substr(slash + 1);
        if (dir.empty()) dir = "/";
    } else if (!full.empty()) {
        pat = full;   // 没有目录部分，例如 "*.gpak"
    }
    if (pat.empty()) pat = "*";
    DIR* d = ::opendir(dir.c_str());
    static int traced = 0;
    if (!d) {
        const int e = errno;
        if (traced++ < 16)
            std::fprintf(stderr,
                         "[shim] FindFirstFileW(\"%s\") dir=\"%s\" pat=\"%s\" -> INVALID (opendir errno=%d)\n",
                         full.c_str(), dir.c_str(), pat.c_str(), e);
        ret0(c, (uint64_t)-1);
        return;
    }
    FindState* fs = new FindState();
    fs->dir = d;
    fs->dirpath = dir;
    fs->pattern = pat;
    if (!find_take_next(c, fs, out)) {
        ::closedir(d);
        delete fs;
        if (traced++ < 16)
            std::fprintf(stderr, "[shim] FindFirstFileW(\"%s\") -> INVALID (\"%s\" 里没有匹配 \"%s\")\n",
                         full.c_str(), dir.c_str(), pat.c_str());
        ret0(c, (uint64_t)-1);
        return;
    }
    const uint64_t h = HandleTable::instance().add(fs);
    if (traced++ < 16)
        std::fprintf(stderr, "[shim] FindFirstFileW(\"%s\") -> h=0x%llx caller=0x%llx\n",
                     full.c_str(), (unsigned long long)h, (unsigned long long)cur_fn_va());
    ret0(c, h);
}

void shim_KERNEL32_FindNextFileW(X64Ctx* c) {
    FindState* fs = (FindState*)(uintptr_t)HandleTable::instance().get(arg0(c));
    const uint64_t out = arg1(c);
    const bool ok = find_take_next(c, fs, out);
    ret0(c, ok ? 1u : 0u);
}
void shim_KERNEL32_FindClose(X64Ctx* c) {
    const uint64_t h = arg0(c);
    FindState* fs = (FindState*)(uintptr_t)HandleTable::instance().get(h);
    if (fs) {
        if (fs->dir) ::closedir(fs->dir);
        fs->dir = nullptr;
        delete fs;
        HandleTable::instance().erase(h);
        handle_table_bump();   // 同一句柄值被再次赋予前必须让缓存失效
    }
    ret0(c, 1);
}
// Windows 契约：**返回值是低 32 位**，`*lpFileSizeHigh` 收的是**高 32 位**。
// 这里原来写的是 `mem_write<uint32_t>(..., (uint32_t)size)` —— 把低 32 位又写了一遍，
// 高半永远是垃圾。真包 5,134,616,316 = 0x1_320C_0C7C：正确高半是 1，
// 旧代码给的是 0x320c0c7c，调用方把 (hi<<32)|lo 拼起来得到 ~3.6e18 的假大小，
// gpak 目录表必然解析错。改成写高半，并加 [gpak-io] 日志让这条判据可见。
// 顺便改用 fstat(fileno(f))：不再靠 fseek/ftell 挪 FILE 偏移（那是 ReadFile 的状态，
// 不该被一次「问大小」扰动），也不依赖 long 的宽度；fstat 失败再退回老路径。
void shim_KERNEL32_GetFileSize(X64Ctx* c) {
    mew_api_hit("GetFileSize");
    FILE* f = file_from_handle(arg0(c));
    uint64_t size = 0;
    bool got = false;
    if (f) {
        struct stat st;
        if (::fstat(::fileno(f), &st) == 0 && st.st_size > 0) { size = (uint64_t)st.st_size; got = true; }
        if (!got) {
            const long cur = std::ftell(f);
            if (std::fseek(f, 0, SEEK_END) == 0) { const long e = std::ftell(f); if (e > 0) size = (uint64_t)e; }
            std::fseek(f, cur, SEEK_SET);
        }
    }
    if (arg1(c)) mem_write<uint32_t>(c, arg1(c), (uint32_t)(size >> 32));
    if (f && is_gpak_handle(arg0(c))) {
        static int g_gpak_gs = 0;
        if (g_gpak_gs++ < 50)
            std::fprintf(stderr, "[gpak-io] GetFileSize size=%llu hi=%u lo=%u caller=0x%llx\n",
                         (unsigned long long)size, (unsigned)(uint32_t)(size >> 32),
                         (unsigned)(uint32_t)size, (unsigned long long)cur_fn_va());
    }
    ret0(c, (uint32_t)size);
}
void shim_WINMM_timeGetTime(X64Ctx* c) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    ret0(c, (uint32_t)(ts.tv_sec * 1000ull + ts.tv_nsec / 1000000ull));
}

// ---------------- exitprocess 轮暴露的三个缺项（run 46144294316） ----------------
// 三个 API 在镜像里的**唯一**调用点（IAT 槽反向扫描 Mewgenics.exe 得到）：
//   EnumResourceNamesW       0x140c066bd（fn 0x140c065ea）：edx=0xe → 资源类型 14=RT_GROUP_ICON，
//                            r8 = 回调 0x140c07dc0，r9 = 栈上一个 0x50 大小的结构
//   FreeLibraryAndExitThread  0x140d4ea8d（fn 0x140d4ea3c）：调用点后面紧跟 int3（noreturn 诱饵）
//   WINMM!timeBeginPeriod     0x140bc935e（fn 0x140bc9330）：与 timeEndPeriod 成对导入
// 三者都只被调用过一次，且都在游戏决定「收工」之后，不影响主流程。

// 枚举资源名：游戏只用它找图标（RT_GROUP_ICON）。我们的 PE 加载器不铺 .rsrc，
// 所以如实回答「这个模块没有该类资源」：一次都不回调、返回 FALSE，
// 并置 ERROR_RESOURCE_TYPE_NOT_FOUND(1813)。
// 不要伪造资源名 —— 假名字会让它接着去 LoadImageW 拿失败句柄，多出一条噪音。
void shim_KERNEL32_EnumResourceNamesW(X64Ctx* c) { mew_api_hit("EnumResourceNamesW");
    static int logged = 0;
    if (logged++ < 8)
        std::fprintf(stderr, "[shim] EnumResourceNamesW(type=%u) -> FALSE（guest 镜像无 .rsrc）\n",
                     (unsigned)(uint32_t)arg1(c));
    // run 46156655665 的实测：这一句把 1813 永久留在 thread_local 的 last-error 里，
    // 之后**每一次** GetLastError() 都读到它 —— 包括游戏自己的错误格式化器
    // 0x140c15820（一轮里 FormatMessageW(id=1813) 出现 15 次，全是假象，真正的失败码
    // 被它盖掉了）。这里先改成不设错误，当作对照实验：1813 消失后如果程序走得更远，
    // 就说明游戏的某条错误分支是被这个陈旧值带偏的，之后我再把「成功时清 last-error」
    // 做成全局规范。
    ret0(c, 0);
}

static bool mew_flet_exit() {
    static int cached = -1;
    if (cached < 0) { const char* v = std::getenv("MEW_FLET_EXIT"); cached = (v && v[0] == '1') ? 1 : 0; }
    return cached == 1;
}

// Windows 语义：先释放模块，然后**立即结束调用线程，永不返回**。
// 但实测（46144294316）guest 在建窗口**之前**就走到这里：调用点 0x140d4ea8d，
// 紧跟一条 int3，栈上是 0x140d4ea3c ← 0x140d4ebd8 这对 teardown helper。
// 老行为是「没实现 → 返回 0 → int3 trap + rsp-repair → 继续跑」，而程序随后确实
// 继续跑到了窗口创建（6155 行）、一直跑到 11,320 行收尾 —— 说明这条路径上 guest
// 并不指望它真的结束进程。所以默认**只记录 + 返回**，保住可观测长度；
// 要按 Windows 语义真结束，用 MEW_FLET_EXIT=1（worker pthread_exit / 主线程 exit）。
void shim_KERNEL32_FreeLibraryAndExitThread(X64Ctx* c) { mew_api_hit("FreeLibraryAndExitThread");
    const uint32_t code = (uint32_t)arg1(c);
    const bool do_exit = mew_flet_exit();
    const bool wrk = is_guest_worker_thread();
    const bool rt = real_threads();
    std::fprintf(stderr, "[shim] FreeLibraryAndExitThread(h=0x%llx code=%u) -> %s\n",
                 (unsigned long long)arg0(c), code, do_exit ? "exit" : "return（默认，保持旧行为）");
    // [thr] 一行判据（前 20 次）：谁在调、是不是 guest worker、真线程开没开、走了哪条路。
    // 这三个入口都是 __declspec(noreturn)，ret0 就是违约，客代码必然掉进 MSVC 铺的 int3；
    // 所以只要日志里出现 ret0(违约)，就一定会配一对 [int3-trap]/[rsp-repair]。
    static int thr_logged = 0;
    if (thr_logged++ < 20)
        std::fprintf(stderr, "[thr] FreeLibraryAndExitThread caller=0x%llx worker=%d real_threads=%d -> %s\n",
                     (unsigned long long)cur_fn_va(), wrk ? 1 : 0, rt ? 1 : 0,
                     !do_exit ? "ret0(违约)" : ((rt && wrk) ? "pthread_exit" : "std::exit"));
    std::fflush(stderr);
    if (!do_exit) { ret0(c, 0); return; }
    if (real_threads() && is_guest_worker_thread()) {
        // 分支必须打出来：否则「env 没生效」和「谓词为假」在日志里长得一模一样。
        std::fprintf(stderr, "[shim] FreeLibraryAndExitThread -> guest_thread_finish(%u) [worker=1]\n", code);
        std::fflush(stderr);
        guest_thread_finish(code);
    }
    std::fprintf(stderr, "[shim] FreeLibraryAndExitThread -> std::exit(%u) [worker=0 real_threads=%d]\n",
                 code, real_threads() ? 1 : 0);
    std::fflush(stderr);
    std::exit((int)code);
}

// 只影响宿主定时器精度，我们不需要真的提高精度；返回 TIMERR_NOERROR(0) 即可。
void shim_WINMM_timeBeginPeriod(X64Ctx* c) { mew_api_hit("timeBeginPeriod");
    static int logged = 0;
    if (logged++ < 4)
        std::fprintf(stderr, "[shim] timeBeginPeriod(%u)\n", (unsigned)(uint32_t)arg0(c));
    ret0(c, 0);
}
void shim_WINMM_timeEndPeriod(X64Ctx* c) { (void)c; ret0(c, 0); }

void shim_KERNEL32_OutputDebugStringA(X64Ctx* c) {
    const char* p = (const char*)guest_ptr_from_ctx(c, arg0(c));
    std::fprintf(stderr, "[game] %s\n", p ? p : "");
    ret0(c, 0);
}

// ---------------- SRW 锁 / 条件变量 / 一次性初始化 ----------------
// Windows 上 std::mutex / std::shared_mutex 底层就是 SRWLOCK；UCRT 的 locale、errno
// 初始化也走 InitOnce。这些对象在 guest 侧只是一个 8 字节不透明槽（静态初值 0），
// 所以宿主按「槽地址」建表，用真正的 pthread 原语实现，而不是返回成功骗过去。
namespace {
// **所有权台账（2026-11-29 第二轮）**：以前这里只有一把 pthread rwlock 和一个 shared
// 计数，没有任何「谁持有」的记录。真线程已经跑起来（run 46180109173 实测 9 次
// CreateThread、2 个 worker 正常 FreeLibraryAndExitThread），这个缺口就会变成
// ①对未持有的 rwlock unlock（pthread 侧 UB）；②TryAcquire 报成功但互斥没生效
//（两条线程同时进临界区，正是表族 SAFE 那类竞态的温床）。
// 所以：槽里记独占持有者与重入深度，线程侧记自己在这一把锁上叠了几层共享。
struct SrwSlot {
    pthread_rwlock_t rw;
    int shared;          // 共享持有者总数（诊断用）
    uintptr_t owner_ex;  // 独占持有者 = pthread_self()；0 = 无人持有
    int ex_depth;        // 独占重入层数（正常恒为 1；同线程重入时才 >1）
    // v112：按指针记账（纯观测）。v110 的 API 表出现 AcquireSRWLockExclusive
    // 134,022 / Release 134,020 的 2 次未配平，但那是全局计数、看不出是哪把锁；
    // 这里按 guest SRW 地址分别记，dump 时只打不配平的条目。
    std::atomic<unsigned long long> n_ae{0}, n_re{0}, n_as{0}, n_rs{0};
};
struct CvSlot  { pthread_cond_t cv; pthread_mutex_t mu; };

// 本线程在每把 SRW 上的共享层数：Windows 允许同线程重复 AcquireShared，
// 每次 Release 扣一层 —— 这是「谁持有」的另一半。
thread_local std::unordered_map<const SrwSlot*, int> t_srw_shared;

std::mutex& g_sync_mu() { static std::mutex m; return m; }
std::unordered_map<uint64_t, SrwSlot*>& srw_table() { static std::unordered_map<uint64_t, SrwSlot*> m; return m; }
std::unordered_map<uint64_t, CvSlot*>&  cv_table()  { static std::unordered_map<uint64_t, CvSlot*>  m; return m; }
std::unordered_map<uint64_t, int>&      once_table(){ static std::unordered_map<uint64_t, int>      m; return m; }

SrwSlot* srw_for(uint64_t addr, bool create) {
    if (!addr) return nullptr;
    std::lock_guard<std::mutex> lk(g_sync_mu());
    auto it = srw_table().find(addr);
    if (it != srw_table().end()) return it->second;
    if (!create) return nullptr;
    SrwSlot* s = new SrwSlot();
    pthread_rwlock_init(&s->rw, nullptr);
    s->shared = 0;
    s->owner_ex = 0;
    s->ex_depth = 0;
    srw_table()[addr] = s;
    return s;
}

CvSlot* cv_for(uint64_t addr, bool create) {
    if (!addr) return nullptr;
    std::lock_guard<std::mutex> lk(g_sync_mu());
    auto it = cv_table().find(addr);
    if (it != cv_table().end()) return it->second;
    if (!create) return nullptr;
    CvSlot* s = new CvSlot();
    pthread_cond_init(&s->cv, nullptr);
    pthread_mutex_init(&s->mu, nullptr);
    cv_table()[addr] = s;
    return s;
}
// v25：快照时把「此刻仍被独占持有的 SRW」连同持有者一起点名。
// owner_ex 是 pthread_self() 的数值形式，和每条 guest 线程的 tid 比一遍就能把锁
// 映射回 h= 线程；如果持有者既不是任何 h= 也不是快照线程自己，那也是一条信息。
// 刻意**不加 g_sync_mu**：这张表只在 srw_for/cv_for 里短暂持锁，快照线程是崩溃
// 监控那条，宁可读到撕裂值也不能在诊断路径上抢锁把自己挂死。
void dump_srw_owners() {
    int held = 0, shown = 0;
    for (auto& kv : srw_table()) {
        SrwSlot* s = kv.second;
        if (!s || !s->owner_ex) continue;
        ++held;
        if (shown >= 12) continue;
        ++shown;
        const pthread_t owner = (pthread_t)s->owner_ex;
        uint64_t owner_h = 0;
        for (auto& tk : g_threads) {
            if (tk.second && pthread_equal(tk.second->tid, owner)) { owner_h = tk.first; break; }
        }
        std::fprintf(stderr,
                     "[threads]   LOCK srw=0x%llx depth=%d shared=%d owner_h=0x%llx owner=%s\n",
                     (unsigned long long)kv.first, s->ex_depth, s->shared,
                     (unsigned long long)owner_h,
                     pthread_equal(pthread_self(), owner) ? "snapshot-thread" : "other-thread");
    }
    if (held == 0)
        std::fprintf(stderr, "[threads]   LOCK none-held-ex\n");
    else if (held > shown)
        std::fprintf(stderr, "[threads]   LOCK ... %d more held\n", held - shown);
}

}  // namespace

// InitializeSRWLock / InitializeConditionVariable：Windows 语义是「把对象写成初始状态」，
// 返回 void。这两个以前**完全没实现**，于是 GetProcAddress("InitializeSRWLock") 返回 0，
// 调用方把 0 当函数指针直接 call -> SIGSEGV(fault=0xffffffffffffffff)，
// 实测 run 46084959550。我们的锁在首次 srw_for / cv_for 时懒创建，
// 这里提前建好，语义等价。
// 地址去重：同一个 cv/srw 会被反复 Initialize（对象复用），一轮里只打第一条。
// **只加打印，不改语义**（9bc383d9 里原样有这段，v9 整文件覆盖时丢了）。
static bool note_once(uint64_t* arr, int& n, uint64_t v) {
    for (int i = 0; i < n; ++i) if (arr[i] == v) return false;
    if (n < 32) { arr[n++] = v; return true; }
    return false;
}
void shim_KERNEL32_InitializeSRWLock(X64Ctx* c) {
    const uint64_t srw = arg0(c);
    (void)srw_for(srw, true);
    // 「这对 cv/srw 是谁建的」只能靠创建点归因：ret 用真实返回地址，
    // 不用 cur_fn_va()（后者是「当前函数」，在共享尾块里会指错人）。
    static uint64_t seen[32]; static int nseen = 0;
    if (note_once(seen, nseen, srw))
        std::fprintf(stderr, "[srwinit] srw=0x%llx ret=0x%llx fn=0x%llx\n",
                     (unsigned long long)srw,
                     (unsigned long long)mew_guest_ret(c),
                     (unsigned long long)cur_fn_va());
    ret0(c, 0);
}
void shim_KERNEL32_InitializeConditionVariable(X64Ctx* c) {
    const uint64_t cvv = arg0(c);
    (void)cv_for(cvv, true);
    static uint64_t seen[32]; static int nseen = 0;
    if (note_once(seen, nseen, cvv))
        std::fprintf(stderr, "[cvinit] cv=0x%llx ret=0x%llx fn=0x%llx\n",
                     (unsigned long long)cvv,
                     (unsigned long long)mew_guest_ret(c),
                     (unsigned long long)cur_fn_va());
    ret0(c, 0);
}

// ---- 台账查询：所有 Release / 所有等待都先问这里 ----
// 结构上杜绝「对未持有的 rwlock unlock」：pthread 侧那是 UB，MSVC STL 侧是假互斥。
static bool srw_holds_ex(const SrwSlot* s) {
    return s && s->owner_ex != 0 && s->owner_ex == (uintptr_t)pthread_self();
}
static int srw_shared_depth(const SrwSlot* s) {
    const auto it = t_srw_shared.find(s);
    return it == t_srw_shared.end() ? 0 : it->second;
}
// 每一次 push 都对应一次真实的 rdlock；pop 必须同样一一对应，否则释放侧会 credit 漂移。
static void srw_shared_push(SrwSlot* s) {
    __atomic_add_fetch(&s->shared, 1, __ATOMIC_SEQ_CST);
    t_srw_shared[s] += 1;
}
static void srw_shared_pop(SrwSlot* s) {
    const auto it = t_srw_shared.find(s);
    if (it != t_srw_shared.end() && --it->second <= 0) t_srw_shared.erase(it);
    __atomic_sub_fetch(&s->shared, 1, __ATOMIC_SEQ_CST);
}

void shim_KERNEL32_AcquireSRWLockExclusive(X64Ctx* c) {
    mew_api_hit("AcquireSRWLockExclusive");
    SrwSlot* s = srw_for(arg0(c), true);
    if (s) {
        s->n_ae.fetch_add(1, std::memory_order_relaxed);
        const int rc = pthread_rwlock_wrlock(&s->rw);
        if (rc == 0) {
            s->owner_ex = (uintptr_t)pthread_self();
            s->ex_depth = 1;
        } else {
            // 同线程重入（EDEADLK）。Windows 上这里同样是死锁；不能把进程挂死，
            // 记一层逻辑深度、按「已持有」继续，Release 侧会成对扣回。
            static int logged = 0;
            if (logged++ < 8)
                std::fprintf(stderr,
                             "[srw-reenter] srw=0x%llx rc=%d caller=0x%llx (同线程重入，按已持有处理)\n",
                             (unsigned long long)arg0(c), rc, (unsigned long long)cur_fn_va());
            s->owner_ex = (uintptr_t)pthread_self();
            if (s->ex_depth < 1) s->ex_depth = 1; else ++s->ex_depth;
        }
    }
    ret0(c, 0);
}
void shim_KERNEL32_AcquireSRWLockShared(X64Ctx* c) {
    mew_api_hit("AcquireSRWLockShared");
    SrwSlot* s = srw_for(arg0(c), true);
    if (s) {
        s->n_as.fetch_add(1, std::memory_order_relaxed);
        const int rc = pthread_rwlock_rdlock(&s->rw);
        if (rc == 0) {
            srw_shared_push(s);
        } else {
            static int logged = 0;
            if (logged++ < 8)
                std::fprintf(stderr,
                             "[srw-reenter] srw=0x%llx rc=%d caller=0x%llx (共享获取失败，未记账)\n",
                             (unsigned long long)arg0(c), rc, (unsigned long long)cur_fn_va());
        }
    }
    ret0(c, 0);
}
void shim_KERNEL32_ReleaseSRWLockExclusive(X64Ctx* c) {
    mew_api_hit("ReleaseSRWLockExclusive");
    SrwSlot* s = srw_for(arg0(c), false);
    if (!s) { ret0(c, 0); return; }                 // 从来没建过这把锁：无可释放
    s->n_re.fetch_add(1, std::memory_order_relaxed);
    if (!srw_holds_ex(s)) {
        // 不是持有者 -> 跳过。以前这里直接 unlock，放掉的就是别人的锁。
        static int logged = 0;
        if (logged++ < 8)
            std::fprintf(stderr,
                         "[srw-bad-release] srw=0x%llx caller=0x%llx (本线程未持有独占，跳过释放)\n",
                         (unsigned long long)arg0(c), (unsigned long long)cur_fn_va());
        ret0(c, 0);
        return;
    }
    if (s->ex_depth > 1) {
        --s->ex_depth;                               // 逻辑层：没有对应的 pthread 持有
    } else {
        s->ex_depth = 0;
        s->owner_ex = 0;
        pthread_rwlock_unlock(&s->rw);
    }
    ret0(c, 0);
}
void shim_KERNEL32_ReleaseSRWLockShared(X64Ctx* c) {
    mew_api_hit("ReleaseSRWLockShared");
    SrwSlot* s = srw_for(arg0(c), false);
    if (!s || srw_shared_depth(s) <= 0) {
        static int logged = 0;
        if (logged++ < 8)
            std::fprintf(stderr,
                         "[srw-bad-release] srw=0x%llx caller=0x%llx (本线程未持有共享，跳过释放)\n",
                         (unsigned long long)arg0(c), (unsigned long long)cur_fn_va());
        ret0(c, 0);
        return;
    }
    s->n_rs.fetch_add(1, std::memory_order_relaxed);
    srw_shared_pop(s);
    pthread_rwlock_unlock(&s->rw);                   // 每层对应一次真实 rdlock
    ret0(c, 0);
}
// ===== v112：SRW 按指针记账的 dump（纯观测）=====
// v110 的 API 表是全局计数：AcquireSRWLockExclusive 134,022 vs Release 134,020（差 2），
// 共享侧 667,548 完全配平、CS 627,054 也配平。全局差 2 看不出是哪把锁、哪条路径，
// 这里按 guest SRW 地址分开记，只打不配平的条目。
static void mew_srw_dump(const char* why) {
    static int done = 0;
    if (done++) return;
    unsigned long long tae = 0, tre = 0, tas = 0, trs = 0;
    size_t nlocks = 0;
    std::fprintf(stderr, "\n===== SRW BALANCE (%s) =====\n", why);
    {
        std::lock_guard<std::mutex> lk(g_sync_mu());
        nlocks = srw_table().size();
        for (auto& kv : srw_table()) {
            SrwSlot* sl = kv.second;
            const unsigned long long ae = sl->n_ae.load(std::memory_order_relaxed);
            const unsigned long long re = sl->n_re.load(std::memory_order_relaxed);
            const unsigned long long as_ = sl->n_as.load(std::memory_order_relaxed);
            const unsigned long long rs = sl->n_rs.load(std::memory_order_relaxed);
            tae += ae; tre += re; tas += as_; trs += rs;
            if (ae != re || as_ != rs)
                std::fprintf(stderr,
                             "  [srw] addr=0x%llx acq_ex=%llu rel_ex=%llu acq_sh=%llu rel_sh=%llu\n",
                             (unsigned long long)kv.first, ae, re, as_, rs);
        }
    }
    std::fprintf(stderr,
                 "  [srw] totals acq_ex=%llu rel_ex=%llu acq_sh=%llu rel_sh=%llu locks=%zu\n",
                 tae, tre, tas, trs, nlocks);
    std::fprintf(stderr, "===== SRW BALANCE END =====\n");
    std::fflush(stderr);
}

// 由 runtime 的 mew_unimpl_dump 弱符号调用：timeout / crash / exit 三种收尾都能倒出。
void mew_extra_dump(const char* why) {
    mew_gpak_ring_dump_ex(why, 1);   // timeout / crash / exit 收尾：无条件打尾部 200 条
    mew_srw_dump(why);
}

void shim_KERNEL32_TryAcquireSRWLockExclusive(X64Ctx* c) {
    // **只改这一处行为**：真的去拿；拿不到就返回 FALSE。
    // 小炸鱼提的 EDEADLK -> std::system_error（run 46047307348 的 [cxx-eh] #1）
    // 不能再复活，所以同线程已持有时**根本不碰 pthread**，直接按 Windows 语义
    // 判 FALSE（Windows 的 TryAcquire 对已持有的锁就是失败）。
    SrwSlot* s = srw_for(arg0(c), true);
    if (!s) { ret0(c, 0); return; }
    if (srw_holds_ex(s)) { ret0(c, 0); return; }
    const int rc = pthread_rwlock_trywrlock(&s->rw);
    if (rc == 0) {
        s->owner_ex = (uintptr_t)pthread_self();
        s->ex_depth = 1;
        ret0(c, 1);
    } else {
        ret0(c, 0);                                  // EBUSY/EDEADLK -> 真的没拿到
    }
}
void shim_KERNEL32_TryAcquireSRWLockShared(X64Ctx* c) {
    // 同上：只在宿主 tryrdlock 真成功时才算持有并返回成功。
    SrwSlot* s = srw_for(arg0(c), true);
    if (!s) { ret0(c, 0); return; }
    if (srw_holds_ex(s)) { ret0(c, 0); return; }      // 自己拿着独占：共享也拿不到
    const int rc = pthread_rwlock_tryrdlock(&s->rw);
    if (rc == 0) {
        srw_shared_push(s);
        ret0(c, 1);
    } else {
        ret0(c, 0);
    }
}

// SleepConditionVariableSRW：释放 srw → 等条件 → 重新加锁。
// 模式只看 flags 的 CONDITION_VARIABLE_LOCKMODE_SHARED（不再按「有没有人持共享」猜），
// 释放/重取都走同一份所有权台账：不是持有者就绝不 unlock。
// 存活工作线程数（started && !finished）。零工作线程 + 纯超时 = 没人会来唤醒，
// 与其把 600 秒烧成一串 10ms 片，不如在诊断行里直接点名。
static int mew_live_workers() {
    std::lock_guard<std::mutex> lk(g_thread_mu);
    int n = 0;
    for (const auto& kv : g_threads) {
        GuestThread* t = kv.second;
        if (!t || !t->started) continue;
        // finished 的写出端现在在 t->mu 下（guest_thread_main / guest_thread_finish），
        // 这里必须用同一把锁读，否则是数据竞争、值可能被编译器缓存在寄存器里。
        // 锁序：g_thread_mu -> t->mu，全仓没有反向获取路径。
        std::lock_guard<std::mutex> tl(t->mu);
        if (!t->finished) ++n;
    }
    return n;
}

// ---------------- [cvbt]：等待者的 guest 栈归因 ----------------
// `caller=` 停在 CRT 包装上（0x140d1f7e4 = _Cnd_wait：函数体第 9 条就是
// `call [SleepConditionVariableSRW]`，参数 rcx+8 / rdx+0x10 / ms=INFINITE；
// 0x140bdd9d0 = 定时版），只能说明「CRT 在等」，看不出**游戏侧**是谁在等。
// 这里在等待入口扫 guest 栈，按 kimi 的规矩把每个候选**减 1** 再校验：候选减 1 必须
// 落在 dispatch 表「某个已登记入口 .. 下一个入口」之间、且离入口不超过 0x20000，
// 才算疑似返回地址；CRT/_Mtx 包装自己跳过。只跟随 log_wait 节流打，量可控。
static void cvbt_dump(X64Ctx* c, uint64_t cv) {
    if (c == nullptr) return;
    auto& v = dispatch_vas();
    if (v.size() < 2) return;
    const uint64_t rsp = c->rsp;
    if (rsp <= 0x10000ULL || rsp >= 0x7fffffff0000ULL) return;
    const uint64_t kTextLo = 0x140001000ull;   // .text 起
    const uint64_t kTextHi = 0x140e3e684ull;   // .text 止（RVA 0x1000 + 0xe3d684）
    std::fprintf(stderr, "[cvbt] cv=0x%llx rsp=0x%llx\n",
                 (unsigned long long)cv, (unsigned long long)rsp);
    int shown = 0;
    for (int i = 0; i < 96 && shown < 5; ++i) {
        const uint64_t a = rsp + (uint64_t)i * 8ull;
        if (!guest_mapped(a, 8)) break;
        uint64_t val = 0;
        std::memcpy(&val, reinterpret_cast<const void*>((uintptr_t)(a + c->mem_bias)), 8);
        if (val <= kTextLo || val > kTextHi) continue;
        if (val == 0x140d1f7e4ull || val == 0x140bdd9d0ull) continue;  // CRT 包装
        if (val == 0x1409694c0ull) continue;                           // _Mtx_lock 包装
        const uint64_t probe = val - 1;                                // 减 1：落进 call 指令体内
        auto it = std::upper_bound(v.begin(), v.end(), probe);
        if (it == v.begin()) continue;
        const uint64_t lo = *(it - 1);
        if (probe - lo >= 0x20000ull) continue;   // 离入口太远，更像栈上的普通数据
        std::fprintf(stderr, "[cvbt]   [%d] rsp+0x%02x ret=0x%llx fn=0x%llx(+0x%llx)\n",
                     shown, (unsigned)(i * 8), (unsigned long long)val,
                     (unsigned long long)lo, (unsigned long long)(probe - lo));
        ++shown;
    }
    if (shown == 0)
        std::fprintf(stderr, "[cvbt]   (栈上 96 个槽里没有可信的返回地址)\n");
}


// ---------------- [hot] 栈顶采样直方图（poor-man's profiler） ----------------
// 为什么要它：v60b/v61 把卡点从「死锁」改成「解码吞吐」——
//   主循环 443,629 组 viewport/polygonMode/pointSize/lineWidth 四连发 ≈ 246 fps，
//   而解码线程只有 11,200 次位流读/秒（[fam] 按 t= 算出）。
//   35MB 的 game_intro.swf 按这速率要 53 分钟，1800 秒窗口永远不够。
// X64Ctx 没有 RIP 字段，采不到精确 PC，所以退一步采**栈上第一个落在 .text 的返回地址**
// （= 当前执行者的调用者），按它做桶：回答「时间压在哪个函数族」，不追精确行号。
// 采样时钟直接复用 SleepConditionVariableSRW（崩溃处理器的等待线程每毫秒调一次，900/s），
// 这里限到 ~60/s。MEW_HOT=1 才开，默认关，不改变其它轮。
static inline bool mew_hot_in_text(uint64_t v) {
    return v > 0x140001000ull && v < 0x140e3e684ull;   // .text 起止
}
struct MewHotBucket { uint64_t key, cnt; };

static void mew_hot_tick(X64Ctx* self) {
    static int on = -1;
    if (on < 0) {
        const char* v = std::getenv("MEW_HOT");
        on = (v && v[0] == '1') ? 1 : 0;
    }
    (void)self;
    if (!on) return;
    static uint64_t s_last_ms = 0, s_next_print = 0, s_samples = 0, s_overflow = 0;
    // v112：192 -> 1024。v110 末尾 overflow=9,684/23,447（41% 采样因桶满被丢弃），
    // 正好把「读停后那 500 秒在干什么」整段丢掉了；1024 桶对内存无压力。
    static MewHotBucket s_b[1024];
    static int s_nb = 0;
    const uint64_t now = mew_now_ms();
    if (s_last_ms && now - s_last_ms < 15) return;   // ~60/s
    s_last_ms = now;
    if (!s_next_print) s_next_print = now + 60000ull;

    auto sample = [&](X64Ctx* c) {
        if (!c) return;
        const uint64_t rsp = c->rsp;
        if (rsp <= 0x10000ull || rsp >= 0x7fffffff0000ull) return;
        if (!guest_mapped(rsp, 8 * 24)) return;
        uint64_t key = 0;
        for (int i = 0; i < 24 && !key; ++i) {
            uint64_t v = 0;
            std::memcpy(&v, reinterpret_cast<const void*>((uintptr_t)(rsp + (uint64_t)i * 8ull)), 8);
            if (mew_hot_in_text(v)) key = v;
        }
        if (!key) return;
        ++s_samples;
        for (int i = 0; i < s_nb; ++i)
            if (s_b[i].key == key) { ++s_b[i].cnt; return; }
        if (s_nb < 1024) { s_b[s_nb].key = key; s_b[s_nb].cnt = 1; ++s_nb; }
        else ++s_overflow;
    };

    {
        std::lock_guard<std::mutex> lk(g_thread_mu);
        for (auto& kv : g_threads) {
            GuestThread* t = kv.second;
            if (!t || !t->started || t->finished) continue;
            sample(t->ctx_ptr);
        }
        sample(g_main_rec.ctx_ptr);
    }

    if (now >= s_next_print) {
        s_next_print = now + 60000ull;
        std::fprintf(stderr, "[hot] t=%llums samples=%llu buckets=%d overflow=%llu\n",
                     (unsigned long long)now, (unsigned long long)s_samples, s_nb,
                     (unsigned long long)s_overflow);
        for (int k = 0; k < 12; ++k) {
            int best = -1;
            for (int i = 0; i < s_nb; ++i)
                if (s_b[i].cnt && (best < 0 || s_b[i].cnt > s_b[best].cnt)) best = i;
            if (best < 0) break;
            const double pct = s_samples ? (100.0 * (double)s_b[best].cnt / (double)s_samples) : 0.0;
            std::fprintf(stderr, "[hot]   #%d key=0x%llx n=%llu (%.1f%%)\n", k + 1,
                         (unsigned long long)s_b[best].key, (unsigned long long)s_b[best].cnt, pct);
            s_b[best].cnt = 0;
        }
        for (int i = 0; i < s_nb; ++i) s_b[i].cnt = 0;
        s_samples = 0;
        s_overflow = 0;
        std::fflush(stderr);
    }
}

// v99i：一次性 dump guest 的 _onexit 表（纯只读，60 秒时打一次）。
// 地址待证：0x1413ba9d8 由 0x140d3e504(_onexit) 的 `cmp qword [rip+0x67c4c6],-1`
// 与 `lea rcx,[rip+0x67c4b0]` 两处推出，落在 .data 的 BSS 尾段。
static void dump_onexit_once(X64Ctx* c) {
    static bool done = false;
    if (done) return;
    static const auto t0 = std::chrono::steady_clock::now();
    if (std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - t0).count() < 60) return;
    done = true;
    const uint64_t B = 0x1413ba9d8ULL, E = 0x1413ba9e0ULL;
    if (!guest_mapped(B, 16)) {
        std::fprintf(stderr, "[onexit] globals unmapped\n");
        return;
    }
    const uint64_t b = mem_read<uint64_t>(c, B);
    const uint64_t e = mem_read<uint64_t>(c, E);
    std::fprintf(stderr, "[onexit] begin=0x%llx end=0x%llx\n",
                 (unsigned long long)b, (unsigned long long)e);
    if (!b || !e || e < b || ((e - b) % 8) || (e - b) > 8ULL * 512ULL) {
        std::fprintf(stderr, "[onexit] not-a-table value(0x%llx,0x%llx) -> skip walk\n",
                     (unsigned long long)b, (unsigned long long)e);
        return;
    }
    const uint64_t n = (e - b) / 8;
    std::fprintf(stderr, "[onexit] entries=%llu\n", (unsigned long long)n);
    int hit = 0;
    for (uint64_t i = 0; i < n; i++) {
        if (!guest_mapped(b + i * 8, 8)) break;
        const uint64_t f = mem_read<uint64_t>(c, b + i * 8);
        if (i < 16)
            std::fprintf(stderr, "[onexit]   [%llu] = 0x%llx\n",
                         (unsigned long long)i, (unsigned long long)f);
        if (f == 0x140a3afa0ULL) hit = 1;
    }
    std::fprintf(stderr, "[onexit] has_publisher_0x140a3afa0=%d\n", hit);
}

void shim_KERNEL32_SleepConditionVariableSRW(X64Ctx* c) { mew_api_hit("SleepConditionVariableSRW");
    dump_onexit_once(c);
    mew_hot_tick(c);
    // **gate 边沿检测**（run 46069971296 的教训：这个 32 位状态字真的会被写 0->1，
    // 但只在单线程那轮出现过一次，靠周期快照会漏）。这里每次等待前读一次 dword，
    // 只在值变化时打一行 —— 一个 dword 读的代价可以忽略，而它是唯一不依赖
    // dispatch 是否落在函数边界上的证据。0=未发布 1=已发布待取 2=已取走 3=取消。
    {
        static uint32_t s_gate_prev = 0;
        static int s_gate_logged = 0;
        const uint32_t gnow = mem_read<uint32_t>(c, 0x1413c4758ull);
        if (gnow != s_gate_prev) {
            if (s_gate_logged++ < 64)
                std::fprintf(stderr,
                             "[gate] %u -> %u caller=0x%llx cv=0x%llx (0=未发布 1=待取 2=已取 3=取消)\n",
                             s_gate_prev, gnow,
                             (unsigned long long)cur_fn_va(),
                             (unsigned long long)arg0(c));
            s_gate_prev = gnow;
        }
    }
    // [condstat] 空转分布统计（纯诊断，不改语义）。
    // run 46169415454：600 秒里 41,000,000 次等待全部立刻返回 TRUE，但 [cond] 日志有 12 条上限，
    // 只能看到前 12 条样本，分不清是同一个 cv 还是多个。这里按 (caller, cv, srw) 分桶累计，
    // 每 10 万次把各桶打到 stderr —— 不用等进程退出，SIGKILL 也留得下证据。
    {
        struct CondStat { uint64_t caller, cv, srw, cnt; };
        static CondStat st[8]{};
        static int ns = 0;
        static uint64_t total = 0;
        const uint64_t caller = cur_fn_va();
        const uint64_t cv = arg0(c), srw = arg1(c);
        ++total;
        int slot = -1;
        for (int i = 0; i < ns; ++i)
            if (st[i].caller == caller && st[i].cv == cv && st[i].srw == srw) { slot = i; break; }
        if (slot < 0 && ns < 8) { slot = ns++; st[slot] = CondStat{caller, cv, srw, 0}; }
        if (slot >= 0) ++st[slot].cnt;
        if (total % 100000 == 0) {
            std::fprintf(stderr, "[condstat] total=%llu distinct=%d\n", (unsigned long long)total, ns);
            for (int i = 0; i < ns; ++i)
                std::fprintf(stderr, "[condstat]   caller=0x%llx cv=0x%llx srw=0x%llx n=%llu\n",
                             (unsigned long long)st[i].caller, (unsigned long long)st[i].cv,
                             (unsigned long long)st[i].srw, (unsigned long long)st[i].cnt);
        }
    }
    // **单线程模拟：没有别的线程会来 Wake，真等就是死锁。**
    // run 46023439342 的卡死（0x140d1f7e4，rsp 30 分钟不动）就是这条：
    // 原来这里走 pthread_cond_wait(INFINITE)，没人 signal，永远不返回。
    // 现在**一律按「已被唤醒」返回 TRUE**，并打一行日志让下一轮 artifact 能证实这条路径。
    const uint32_t ms = (uint32_t)arg2(c);
    // **限时等待也必须返回 TRUE（run 46118344430 的新根因，是我自己引入的回归）。**
    // ae69621 把 GetLastError 做成真实现之后，`ms != INFINITE -> 返回 FALSE(0)` 这条
    // 分支就变成致命缺陷：CRT 的 _Cnd_wait 把 FALSE 解释成失败，再拿 GetLastError() 的
    // **残留值**当失败原因交给 _Throw_C_error，于是抛出
    //   std::system_error(35 "resource deadlock would occur")
    //   std::system_error(11 "resource unavailable try again")
    // ——本轮 [cxx-eh] #1/#2/#3 全是这么来的，最后一次没人接住，展开阶段崩在
    // [SAFE] unmapped read addr=0x1c。以前 GetLastError 恒返回 0，返回 FALSE 会被当成
    // 成功（_Rc==0），所以这个坑一直没露头。
    // 单线程模拟下没有任何线程会真的 signal，正确做法只有一个：一律「假装已被唤醒」，
    // 让等待方回上层重检 predicate。宁可多转一圈，也不能抛异常把进程打死。
    const uint64_t ret = 1ull;
    // 带上 caller：run 46055985114 里 485 次 wake 都是同一个 cv(0x509355c0)，
    // 只有 caller 能区分「SDL 事件队列在转」还是「引擎自己的 job 池在等不存在的线程」。
    // 参数顺序修正（run 46065844562 的日志误读）：SleepConditionVariableSRW(cv, srw, ms, flags)
    // 的第一个参数是 rcx=cv、第二个是 rdx=srw。这里一直把 arg1(rdx) 当 cv 打印，
    // 于是「0x1412f80a0 没人唤醒」是假象——0x1412f80a0 是 SRW 锁，真 cv 是 rcx 那个。
    // 实测对照：wait 的 rcx=0x1413c62e8，而 _Cnd_signal 打的 wake cv=0x1413c62e8 —— 同一个对象，
    // 所以那条「两个 cv 永不配对」的结论作废。
    // 计数分开：以前 20 条名额全被 INFINITE 占满，限时等待一次都没打出来（本轮 20 条
    // [cond] wait 全是 ms=4294967295），正是因为看不见，这个坑才拖到建窗成功之后才暴露。
    static int wait_inf_logged = 0;
    static int wait_timed_logged = 0;
    const bool ms_inf = (ms == 0xFFFFFFFFu);
    // **这里以前硬编码 "-> signaled(1)"**，从来没反映过真实返回值：run 46169415454 那
    // 4100 万次空转里的 12 条「signaled」全是假的，判据因此白等一轮。现在拆成
    // enter/done 两条，done 打真实 rc（0=真被唤醒，ETIMEDOUT=纯超时）。
    const bool log_wait = ms_inf ? (wait_inf_logged++ < 12) : (wait_timed_logged++ < 24);
    if (log_wait)
        std::fprintf(stderr, "[cond] wait enter cv=0x%llx srw=0x%llx ms=%u(%s) caller=0x%llx\n",
                     (unsigned long long)arg0(c), (unsigned long long)arg1(c), ms,
                     ms_inf ? "INFINITE" : "timed",
                     (unsigned long long)cur_fn_va());
    if (log_wait) cvbt_dump(c, arg0(c));
    (void)cv_for; (void)srw_for;
    // **真正的语义：释放调用方持有的 SRW → 等待 → 重新获取。**
    // 以前这里只「假装已唤醒」就返回，SRW 一直攥在等待方手里；别的线程要改 predicate
    // 就必须先拿同一把 SRW，于是全都堵在 pthread_rwlock_wrlock 里进不来，
    // 结果没有任何线程能让 predicate 变化，等待方在 _Cnd_wait 里空转到超时
    // （run 46098382772 实测 216,779,760 次；adfd412 的 205,042,261 次是同一个死结，
    //  那次能推进只是抢锁顺序恰好对）。这才是「关检测 / 加退让都推不动」的真正原因。
    {
        // **2026-11-29 第二轮修正**：等待时不再「就地补建」。
        // 补建出来的是一把全新的初始态 rwlock，调用方并不持有它，紧接着的
        // pthread_rwlock_unlock 就是对未持有锁 unlock（pthread 侧 UB）——小炸鱼点的
        // 就是这一句。缺槽只能说明这把锁从未经过我们的 Acquire：那就什么也不碰，
        // 立刻按「伪唤醒」返回 TRUE，**保持与上一轮同一行为**（不把 200 万次空转
        // 变成 200 万次 10ms 真睡眠，避免拿“慢了/快了”当进展）。
        // [srw-lazy] 从此恒为 0（tag 保留给判据对照）；缺槽看 [srw-null]。
        SrwSlot* s = srw_for(arg1(c), false);
        if (!s) {
            static int null_logged = 0;
            if (null_logged++ < 8)
                std::fprintf(stderr,
                             "[srw-null] srw=0x%llx cv=0x%llx caller=0x%llx (缺槽：不释放、不等待)\n",
                             (unsigned long long)arg1(c), (unsigned long long)arg0(c),
                             (unsigned long long)cur_fn_va());
        }
        CvSlot*  v = cv_for(arg0(c), true);     // cv 可能还没建（等待方先到）
        const uint32_t flags = (uint32_t)arg3(c);
        const bool shared = (flags & 1u) != 0;  // CONDITION_VARIABLE_LOCKMODE_SHARED
        // **2026-11-29：把「假唤醒空转」换成「有界真阻塞」。**
        // 老实现是 unlock -> sched_yield -> 立刻重新加锁 -> 返回 TRUE：等待方在微秒级
        // 把锁抢回来，想让 predicate 变真的生产者线程拿不到写锁，于是 600 秒里 4100 万次
        // 等待全部白转（run 46169415454）。
        // 新实现只改一处行为：**等待期间真的睡着**（一片 slice_ms），睡醒后照样返回 TRUE。
        // 为什么不做成 pthread_cond_wait 一直等：单线程/生产者已死的轮次会直接死锁，
        // 而现在这种「睡一片就返回」对条件变量语义完全合法（spurious wakeup），
        // 调用方本来就该回上层重检 predicate。切片默认 10ms，可用 MEW_COND_SLICE_MS 覆盖。
        static uint32_t s_slice_ms = 0;
        if (s_slice_ms == 0) {
            s_slice_ms = 10;
            if (const char* e = std::getenv("MEW_COND_SLICE_MS")) {
                const long v2 = std::strtol(e, nullptr, 0);
                if (v2 > 0 && v2 <= 1000) s_slice_ms = (uint32_t)v2;
            }
        }
        // 释放前必须确认「本线程真的持有」：共享按层数全放、独占放那一把真锁，
        // 唤醒后按原层数恢复。不是持有者就不碰 rwlock。
        const int hold_depth = !s ? 0 : (shared ? srw_shared_depth(s) : s->ex_depth);
        const bool held = s && hold_depth > 0 && (shared || srw_holds_ex(s));
        if (s && !held) {
            // 本线程没持有这把 SRW：绝不释放（以前会解锁别人的锁）。
            static int badwait_logged = 0;
            if (badwait_logged++ < 8)
                std::fprintf(stderr,
                             "[srw-bad-wait] srw=0x%llx cv=0x%llx shared=%d caller=0x%llx (本线程未持有，不释放)\n",
                             (unsigned long long)arg1(c), (unsigned long long)arg0(c),
                             shared ? 1 : 0, (unsigned long long)cur_fn_va());
        }
        if (held) {
            // **等待期间必须把锁彻底放干净**：只扣一层的话，重入（depth>1）时
            // 本线程仍实际持有锁，生产者照样进不来 —— 又回到 4100 万次空转。
            if (shared) {
                for (int i = 0; i < hold_depth; ++i) {
                    srw_shared_pop(s);
                    pthread_rwlock_unlock(&s->rw);   // 每层 = 一次真实 rdlock
                }
            } else {
                s->ex_depth = 0;
                s->owner_ex = 0;
                pthread_rwlock_unlock(&s->rw);
            }

            const bool inf = (ms == 0xFFFFFFFFu);
            uint32_t slice_ms = inf ? s_slice_ms : ms;
            if (slice_ms == 0) slice_ms = 1;    // ms=0 也不能转成无限等
            int rc = ETIMEDOUT;
            if (v) {
                struct timespec ts;
                clock_gettime(CLOCK_REALTIME, &ts);
                const long add_ns = (long)(slice_ms % 1000u) * 1000000L;
                ts.tv_sec += (time_t)(slice_ms / 1000u);
                ts.tv_nsec += add_ns;
                if (ts.tv_nsec >= 1000000000L) { ts.tv_nsec -= 1000000000L; ++ts.tv_sec; }
                pthread_mutex_lock(&v->mu);     // 与 Wake* 的那把 mu 配对，避免丢唤醒
                // v23：进入真等待前置 in_cv，返回后立刻清 —— 全线程快照靠它区分
                // 「阻塞在 condvar」和「在转」。g_self_t 在 guest_thread_main 里设置。
                if (g_self_t) g_self_t->in_cv.store(1, std::memory_order_relaxed);
                rc = pthread_cond_timedwait(&v->cv, &v->mu, &ts);
                if (g_self_t) g_self_t->in_cv.store(0, std::memory_order_relaxed);
                pthread_mutex_unlock(&v->mu);
            } else {
                // cv 地址为 0（cv_for 建不出来）才走这里：退回让一次 CPU，保持可编译
                sched_yield();
            }

            // 重新获取：模式只看 flags 的 LOCKMODE_SHARED（不再按“有没有人持共享”
            // 猜），深度恢复到等待前那一层。
            if (shared) {
                for (int i = 0; i < hold_depth; ++i) {
                    if (pthread_rwlock_rdlock(&s->rw) != 0) break;
                    srw_shared_push(s);
                }
            } else {
                if (pthread_rwlock_wrlock(&s->rw) == 0) {
                    s->owner_ex = (uintptr_t)pthread_self();
                    s->ex_depth = hold_depth;        // 恢复等待前的层数
                }
            }

            // 诊断：每 2 万次报一次「被唤醒 vs 纯超时」的比例。这两个数分得开，
            // 就能判「生产者到底有没有在 wake」——比只看总次数有用得多。
            static uint64_t s_wait_n = 0, s_sig_n = 0, s_to_n = 0;
            ++s_wait_n;
            if (rc == 0) ++s_sig_n; else ++s_to_n;
            // v116（纯观测）：按 cv / 按线程累计，供 dump_cv_waits() 打表。
            {
                const unsigned long long cvk = arg0(c);
                const unsigned long long thk = g_self_t ? g_self_t->handle : 0ULL;
                std::lock_guard<std::mutex> lk(g_cvwait_mu);
                MewCvWaitStat& a = g_cvwait_per_cv[cvk];
                ++a.n;
                if (rc == 0) { a.sig_ms += slice_ms; } else { ++a.to; a.wait_ms += slice_ms; }
                MewCvWaitStat& b = g_cvwait_per_thr[thk];
                ++b.n;
                if (rc == 0) { b.sig_ms += slice_ms; } else { ++b.to; b.wait_ms += slice_ms; }
            }
            if ((s_wait_n % 20000) == 0)
                std::fprintf(stderr,
                             "[condwait] n=%llu signaled=%llu timeout=%llu slice_ms=%u "
                             "cv=0x%llx caller=0x%llx real_wake_total=%llu\n",
                             (unsigned long long)s_wait_n, (unsigned long long)s_sig_n,
                             (unsigned long long)s_to_n, slice_ms,
                             (unsigned long long)arg0(c), (unsigned long long)cur_fn_va(),
                             (unsigned long long)g_cv_wake_total_snapshot());
            if (log_wait)
                std::fprintf(stderr, "[cond] wait done cv=0x%llx rc=%d -> %s caller=0x%llx\n",
                             (unsigned long long)arg0(c), rc,
                             rc == 0 ? "signaled" : "timeout",
                             (unsigned long long)cur_fn_va());
            // 等待对象内存快照：cv 只有 8 字节（cnd+8），predicate 在同一个结构里。
            // 每 4 万次拍一次（n=1/40000/80000/...），单侧 0x100 字节，最多 8 张。
            // 目的：拿到「哪一个格子恒为 0」，再拿它的地址去做静态 xref，就能点名
            // 本该把它写成 1 的函数 —— 比继续猜「谁该 wake」有用。
            if (s_wait_n == 1 || (s_wait_n % 40000u) == 0) {
                static int dumped = 0;
                if (dumped++ < 8) {
                    // 窗口取 cv-0x40..cv+0xE0：静态 xref 显示同一组等待对象的
                    // notify 方法还引用 0x1413c62c0/0xc8/0xd0（= cv-0x28/-0x20/-0x18），
                    // 只从 cv-8 起拍会把它们漏掉。predicate 就在这一段里。
                    // 判空：srw/cv 传 0 时减 0x40/0x10 会得到 0xFFFF…F0 这类地址，
                    // 接着连读 12+32 个 qword —— 开 MEW_SAFE_MEM 会把 [SAFE] 刷满噪声、
                    // 关掉就是真崩。宁可少一张快照，不要一条假崩溃。
                    const uint64_t cvq = arg0(c);
                    const uint64_t srwq = arg1(c);
                    if (cvq <= 0x10000ull || srwq <= 0x10000ull) {
                        std::fprintf(stderr, "[condmem] n=%llu 跳过快照: cv=0x%llx srw=0x%llx 非法\n",
                                     (unsigned long long)s_wait_n,
                                     (unsigned long long)cvq, (unsigned long long)srwq);
                    } else {
                    const uint64_t base_q = cvq - 0x40;
                    std::fprintf(stderr, "[condmem] n=%llu cv=0x%llx base=0x%llx\n",
                                 (unsigned long long)s_wait_n, (unsigned long long)cvq,
                                 (unsigned long long)base_q);
                    for (int i = 0; i < 0x120; i += 8) {
                        const uint64_t v = mem_read<uint64_t>(c, base_q + (uint64_t)i);
                        std::fprintf(stderr, "[condmem]   +0x%02x = 0x%llx\n", i,
                                     (unsigned long long)v);
                    }
                    // **真正的 predicate 不在上面这段里**：手解 0x140a3ad50 得到
                    //     lock(mtx); while (*(int*)0x1413c4758 == 0) _Cnd_wait(cnd, mtx);
                    //     if (flag == 1) call 0x140a3a6b0;  xchg [flag], 2;  _Cnd_signal(cnd);
                    // 而 0x140a3ae23（发布方）是 `xchg [flag],1; _Cnd_signal(cnd);` 之后
                    // 自己再等 flag != 1；0x140a3afa0 把它置 3。所以 0/1/2/3 是一台状态机：
                    //    0 = 没发布（等待方睡在这里）  1 = 已发布待取走
                    //    2 = 已被取走                3 = 取消/关闭
                    // 静态 xref：全镜像只有这四个函数读写这个 dword，没有任何
                    // `mov [flag],imm`；写方只有三处 xchg（0x140a3adcd / 0x140a3aeec /
                    // 0x140a3afb0）。所以它恒为 0 等价于「发布方一次都没跑」。
                    {
                        const uint32_t gate = mem_read<uint32_t>(c, 0x1413c4758ull);
                        const uint64_t aux  = mem_read<uint64_t>(c, 0x1413c6368ull);
                        std::fprintf(stderr,
                                     "[condmem] gate 0x1413c4758=0x%x(0=未发布 1=待取 2=已取 3=取消) "
                                     "aux 0x1413c6368=0x%llx\n",
                                     gate, (unsigned long long)aux);
                    }
                    // 互斥体自身状态：_Mtx_t 的 owner/计数在 +0x0..+0x10，SRW 在 +0x10。
                    // 若 owner 指向一个已经退出的线程，就直接解释了「predicate 永远不变」。
                    const uint64_t mtxq = srwq - 0x10;
                    std::fprintf(stderr, "[mtxmem] n=%llu srw=0x%llx mtx=0x%llx\n",
                                 (unsigned long long)s_wait_n, (unsigned long long)srwq,
                                 (unsigned long long)mtxq);
                    for (int i = 0; i < 0x60; i += 8) {
                        const uint64_t v = mem_read<uint64_t>(c, mtxq + (uint64_t)i);
                        std::fprintf(stderr, "[mtxmem]   +0x%02x = 0x%llx\n", i,
                                     (unsigned long long)v);
                    }
                    }
                }
            }
            // 逃生诊断：纯超时累计到 2 万次、且一个存活工作线程都没有 —— 要么生产者
            // 没起来、要么起来了又退了。不改变行为，只把「白等」点名。
            // v18：读停摆后 [rt] 不会再打印（它只在 ReadFile 里），这里每 2 万次
            // 纯超时补报一次「最后读到的偏移」，用来反查是哪个资源卡住的。
            // v25：线程快照原来按「纯超时 10 万次的整数倍」拍 6 张。但 slice=1ms 下
            // 60 万次超时 ≈ 600 秒，前几张全落在停摆之前，等于白拍一轮。
            // 改成：读一停下就立刻拍一张（定位用），之后只在「读已停」状态下每 10 万次补拍。
            bool reads_frozen = false;
            {
                static uint64_t s_last_rt_n = 0;
                static int s_stall_printed = 0;
                // 20 秒一次读都没有才算停：启动期那种 10~20ms 的短停不再占名额。
                reads_frozen = (g_rt_n > 20000 && g_rt_last_read_ns != 0 &&
                                (mew_now_ns() - g_rt_last_read_ns) > 20000000000ull);
                mew_rt_frozen() = reads_frozen;
                if (reads_frozen && s_stall_printed < 8) {
                    ++s_stall_printed;
                    if (s_stall_printed == 1) dump_threads_snapshot("reads-frozen-first");
                    std::fprintf(stderr,
                                 "[rt-stall] no read since n=%llu last_off=%llu last_want=%llu "
                                 "last_n=%llu pure_timeout=%llu caller=0x%llx\n",
                                 (unsigned long long)g_rt_n,
                                 (unsigned long long)g_rt_last_off,
                                 (unsigned long long)g_rt_last_want,
                                 (unsigned long long)g_rt_last_n,
                                 (unsigned long long)s_to_n,
                                 (unsigned long long)cur_fn_va());
                }
                s_last_rt_n = g_rt_n;
            }
            if (s_to_n != 0 && (s_to_n % 100000) == 0) {
                static int thread_dumps = 0;
                if (reads_frozen) {
                    if (thread_dumps < 11) {
                        ++thread_dumps;
                        dump_threads_snapshot("reads-frozen");
                    }
                } else if (thread_dumps == 0 && s_to_n >= 500000) {
                    // 读一直没停（例如卡在读里）：保留一张兜底快照，别让这轮完全没数据。
                    ++thread_dumps;
                    dump_threads_snapshot("late-fallback");
                }
            }
            if (s_to_n != 0 && (s_to_n % 20000) == 0) {
                if (mew_live_workers() == 0) {
                    static int dead_logged = 0;
                    if (dead_logged++ < 8)
                        std::fprintf(stderr,
                                     "[cond-DEADLOCK] 纯超时=%llu 且存活工作线程=0 "
                                     "cv=0x%llx caller=0x%llx\n",
                                     (unsigned long long)s_to_n,
                                     (unsigned long long)arg0(c),
                                     (unsigned long long)cur_fn_va());
                }
            }
        }
    }
    ret0(c, ret);
}

// ---------------- SleepConditionVariableCS：必须与 SRW 版分开 ----------------
// 【实测线索】run 46180109173：SleepConditionVariableSRW 被调 2,118,666 次，但真正
// 走进「有槽 -> 释放 -> 等」的只有 100,003 次（[condwait] 5 条 x 2 万）。差的 200 万次
// 全走 s==nullptr 早退：既不释放也不睡。原因不是锁表坏了，而是**别名**：第二张动态
// 导入表把 SleepConditionVariableCS 也指到了 SRW 实现（见 kApisWin32），而
// CRITICAL_SECTION 的地址在 SRW 表里永远没有槽。SDL3 的 SDL_cond 正是动态取
// SleepConditionVariableCS + 一对 CRITICAL_SECTION（GetProcAddress 记录里确有它）。
// 语义：释放调用方持有的 CS -> 等待 -> 重新进入。不释放就等于把生产者挡在 CS 外面，
// 这能解释「主线程等到 49,939 次还没人 wake、predicate 恒不变」。
void shim_KERNEL32_SleepConditionVariableCS(X64Ctx* c) { mew_api_hit("SleepConditionVariableCS");
    const uint64_t cvv = arg0(c);
    const uint64_t cs  = arg1(c);
    const uint32_t ms  = (uint32_t)arg2(c);
    static uint64_t n_all = 0, n_sig = 0, n_to = 0, n_bad = 0;
    ++n_all;
    // 本线程在这把 CS 上的重入深度（EnterCriticalSection 维护的同一份台账）
    const auto it = g_cs_depth.find(cs);
    const int depth = (it == g_cs_depth.end()) ? 0 : it->second;
    static int enter_logged = 0;
    if (enter_logged++ < 8)
        std::fprintf(stderr,
                     "[cvwait-cs] enter cv=0x%llx cs=0x%llx ms=%u(%s) depth=%d caller=0x%llx\n",
                     (unsigned long long)cvv, (unsigned long long)cs, ms,
                     ms == 0xFFFFFFFFu ? "INFINITE" : "timed", depth,
                     (unsigned long long)cur_fn_va());
    if (depth <= 0) {
        // 没持有就无法「释放再重进」。此时只睡一片再返回（合法的伪唤醒），
        // 绝不碰 CS 的 pthread mutex —— 对未持有的 mutex unlock 同样是 UB。
        static int bad_logged = 0;
        if (bad_logged++ < 8)
            std::fprintf(stderr,
                         "[cvwait-cs-bad] cs=0x%llx cv=0x%llx caller=0x%llx (本线程未持有 CS，不释放)\n",
                         (unsigned long long)cs, (unsigned long long)cvv,
                         (unsigned long long)cur_fn_va());
        ++n_bad;
        if ((n_all % 20000) == 0)
            std::fprintf(stderr, "[cvwait-cs] n=%llu signaled=%llu timeout=%llu bad=%llu\n",
                         (unsigned long long)n_all, (unsigned long long)n_sig,
                         (unsigned long long)n_to, (unsigned long long)n_bad);
        ret0(c, 1);
        return;
    }
    static uint32_t cs_slice_ms = 0;
    if (cs_slice_ms == 0) {
        cs_slice_ms = 10;
        if (const char* e = std::getenv("MEW_COND_SLICE_MS")) {
            const long v = std::strtol(e, nullptr, 0);
            if (v > 0 && v <= 1000) cs_slice_ms = (uint32_t)v;
        }
    }
    uint32_t slice_ms = (ms == 0xFFFFFFFFu) ? cs_slice_ms : ms;
    if (slice_ms == 0) slice_ms = 1;
    // **整段释放**：Enter 侧只在 0->1 时真 lock（重入只加深度），所以这里一次
    // unlock 就把那把 pthread mutex 放干净；等待期间深度记 0，回来后恢复原值。
    // 只降到 depth-1 会留下「重入等待时仍持有 mutex」→ 生产者照样进不来。
    g_cs_depth[cs] = 0;
    uint64_t m = ensure_cs_mutex(c, cs);
    bool unlocked = false;
    if (m) {
        pthread_mutex_unlock((pthread_mutex_t*)(uintptr_t)((int64_t)m + c->mem_bias));
        unlocked = true;
    }
    int rc = ETIMEDOUT;
    CvSlot* v = cv_for(cvv, true);
    if (v) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += (time_t)(slice_ms / 1000u);
        ts.tv_nsec += (long)(slice_ms % 1000u) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_nsec -= 1000000000L; ++ts.tv_sec; }
        pthread_mutex_lock(&v->mu);        // 与 Wake* 同一把 mu，避免丢唤醒
        rc = pthread_cond_timedwait(&v->cv, &v->mu, &ts);
        pthread_mutex_unlock(&v->mu);
    } else {
        sched_yield();
    }
    if (unlocked) pthread_mutex_lock((pthread_mutex_t*)(uintptr_t)((int64_t)m + c->mem_bias));
    g_cs_depth[cs] = depth;                // 恢复等待前的深度
    if (rc == 0) ++n_sig; else ++n_to;
    if ((n_all % 20000) == 0)
        std::fprintf(stderr,
                     "[cvwait-cs] n=%llu signaled=%llu timeout=%llu bad=%llu slice_ms=%u "
                     "cs=0x%llx caller=0x%llx\n",
                     (unsigned long long)n_all, (unsigned long long)n_sig,
                     (unsigned long long)n_to, (unsigned long long)n_bad, slice_ms,
                     (unsigned long long)cs, (unsigned long long)cur_fn_va());
    if (rc == 0) {
        static int sig_logged = 0;
        if (sig_logged++ < 12)
            std::fprintf(stderr,
                         "[cvwait-cs] SIGNALED cs=0x%llx cv=0x%llx caller=0x%llx (CS 已释放，生产者真的唤醒了)\n",
                         (unsigned long long)cs, (unsigned long long)cvv,
                         (unsigned long long)cur_fn_va());
    }
    ret0(c, 1);
}
// 语义修正（run 46055985114 的实测）：x64 下 WakeConditionVariable /
// WakeAllConditionVariable 返回 **BOOL**（非 0 = 成功）。以前这里 ret0(c, 0)，
// 等于每次都告诉调用方「唤醒失败」——建窗到弹窗那 1365 条调用里有 485 条
// WakeAllConditionVariable（35%），就是被这个 0 引着反复重试。

std::mutex g_cvwake_glob_mu;
uint64_t g_cvwake_glob_total = 0;
uint64_t g_cv_wake_total_snapshot() {
    std::lock_guard<std::mutex> lk(g_cvwake_glob_mu);
    return g_cvwake_glob_total;
}

// ---------------- v99：CV 唤醒取证（只读，不改行为） ----------------
// 目标：回答「0x1413c62e8 这把 cv 到底有没有人 wake、唤醒的是不是它」。
// 按 cv 指针分别计数，前 3 次/每 10 万次打点；另外提供一个总数给 [condwait] 那行对照
// （伪唤醒次数 vs 真 wake 次数）。不改任何返回值、不改等待语义。
void cv_wake_note(const char* kind, uint64_t cv, uint64_t caller) {
    static std::mutex mu;
    static std::unordered_map<uint64_t, uint64_t> per;
    static uint64_t total = 0;
    static int shown = 0;
    std::lock_guard<std::mutex> lk(mu);
    ++total;
    { std::lock_guard<std::mutex> g(g_cvwake_glob_mu); ++g_cvwake_glob_total; }
    const uint64_t n = ++per[cv];
    if (n <= 3 && shown < 12) {
        ++shown;
        std::fprintf(stderr, "[cvwake] %s cv=0x%llx n=%llu total=%llu pthread=0x%llx caller=0x%llx\n",
                     kind, (unsigned long long)cv, (unsigned long long)n,
                     (unsigned long long)total, (unsigned long long)pthread_self(),
                     (unsigned long long)caller);
    } else if ((n % 100000) == 0) {
        std::fprintf(stderr, "[cvwake] %s cv=0x%llx n=%llu total=%llu\n", kind,
                     (unsigned long long)cv, (unsigned long long)n, (unsigned long long)total);
    }
}
void dump_threads_once(const char* why) {
    static int done = 0;
    if (done++) return;
    FILE* f = std::fopen("/proc/self/status", "r");
    int threads = -1;
    char line[256];
    if (f) {
        while (std::fgets(line, sizeof line, f))
            if (!std::strncmp(line, "Threads:", 8)) { threads = std::atoi(line + 8); break; }
        std::fclose(f);
    }
    std::fprintf(stderr, "[thr] %s pthread_self=0x%llx threads_in_proc=%d\n", why,
                 (unsigned long long)pthread_self(), threads);
}

void shim_KERNEL32_WakeConditionVariable(X64Ctx* c) { mew_api_hit("WakeConditionVariable");
    cv_wake_note("wake", arg0(c), cur_fn_va());
    CvSlot* cv = cv_for(arg0(c), true);
    if (cv) {
        // 与 SleepConditionVariableSRW 里的 pthread_cond_timedwait 用同一把 mu：
        // 拿着 mu 再 signal，等待方就不会卡在「检查完 predicate、还没进 wait」那条缝里。
        pthread_mutex_lock(&cv->mu);
        pthread_cond_signal(&cv->cv);
        pthread_mutex_unlock(&cv->mu);
    }
    static int logged = 0;
    if (logged++ < 20)
        std::fprintf(stderr, "[cond] wake cv=0x%llx caller=0x%llx\n",
                     (unsigned long long)arg0(c), (unsigned long long)cur_fn_va());
    ret0(c, 1);
}
void shim_KERNEL32_WakeAllConditionVariable(X64Ctx* c) { mew_api_hit("WakeAllConditionVariable");
    cv_wake_note("wakeall", arg0(c), cur_fn_va());
    CvSlot* cv = cv_for(arg0(c), true);
    if (cv) {
        pthread_mutex_lock(&cv->mu);       // 与等待侧同一把 mu，避免丢唤醒
        pthread_cond_broadcast(&cv->cv);
        pthread_mutex_unlock(&cv->mu);
    }
    static int logged = 0;
    if (logged++ < 20) {
        std::fprintf(stderr, "[cond] wakeall cv=0x%llx caller=0x%llx\n",
                     (unsigned long long)arg0(c), (unsigned long long)cur_fn_va());
        // run 46061908947 实测：WakeAll 504 次、SleepConditionVariableSRW 只有 1 次，
        // 说明是「没有等待者还反复唤醒」的空转。caller 落在 thunk 区（0x140bdd9c0）
        // 不可靠，所以前 3 次把调用环尾巴打出来，看真正的函数链。
        if (logged <= 3) call_trace().dump_tail(8);
    }
    ret0(c, 1);   // BOOL：非 0 = 成功（见上）
}

// InitOnce：0=未完成 1=已完成；INIT_ONCE_INIT_FAILED(0x4) 允许后续重试
void shim_KERNEL32_InitOnceBeginInitialize(X64Ctx* c) {
    const uint64_t addr = arg0(c);
    const uint64_t pending = arg2(c);
    const uint64_t ctx_out = arg3(c);
    int state = 0;
    {
        std::lock_guard<std::mutex> lk(g_sync_mu());
        state = once_table()[addr];
    }
    if (pending) mem_write<int32_t>(c, pending, state == 1 ? 0 : 1);
    if (state == 1 && ctx_out) mem_write<uint64_t>(c, ctx_out, 0);
    ret0(c, 1);
}
void shim_KERNEL32_InitOnceComplete(X64Ctx* c) {
    const uint64_t addr = arg0(c);
    const uint32_t flags = (uint32_t)arg1(c);
    std::lock_guard<std::mutex> lk(g_sync_mu());
    once_table()[addr] = (flags & 0x4u) ? 0 : 1;   // 失败 -> 回到可重试
    ret0(c, 1);
}

// ---------------- 线程池（单线程宿主：句柄是真的，任务不真排队） ----------------
// 与 CreateThread（当前返回假句柄、不真起线程）保持一致的语义：
// 只保证调用方拿到有效句柄、不会崩，不假装任务执行过。
namespace {
uint64_t& tp_next() { static uint64_t n = 0x710000000ULL; return n; }
// v99h：句柄 -> 回调指针。只为把「谁被注册成线程池任务」打出来（纯观测）。
std::unordered_map<uint64_t,uint64_t>& tp_cb() { static std::unordered_map<uint64_t,uint64_t> m; return m; }
}
void shim_KERNEL32_CreateThreadpoolWork(X64Ctx* c) {
    const uint64_t cb = arg0(c);
    const uint64_t ctx = arg1(c);
    const uint64_t h = tp_next()++;
    tp_cb()[h] = cb;
    static int logged = 0;
    if (logged++ < 12)
        std::fprintf(stderr, "[tpwork] CreateThreadpoolWork cb=0x%llx ctx=0x%llx -> 0x%llx caller=0x%llx\n",
                     (unsigned long long)cb, (unsigned long long)ctx, (unsigned long long)h,
                     (unsigned long long)cur_fn_va());
    ret0(c, h);
}
void shim_KERNEL32_SubmitThreadpoolWork(X64Ctx* c) {
    const uint64_t h = arg0(c);
    auto it = tp_cb().find(h);
    const uint64_t cb = (it == tp_cb().end()) ? 0ULL : it->second;
    static int logged = 0;
    if (logged++ < 12)
        std::fprintf(stderr, "[tpwork] Submit h=0x%llx cb=0x%llx caller=0x%llx%s\n",
                     (unsigned long long)h, (unsigned long long)cb,
                     (unsigned long long)cur_fn_va(), it == tp_cb().end() ? " (unknown-handle)" : "");
    ret0(c, 0);
}
void shim_KERNEL32_CloseThreadpoolWork(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_KERNEL32_WaitForThreadpoolWorkCallbacks(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_KERNEL32_FreeLibraryWhenCallbackReturns(X64Ctx* c) { (void)c; ret0(c, 0); }

// ---------------- Global*（Win16 时代的堆，很多库还在用） ----------------
void shim_KERNEL32_GlobalAlloc(X64Ctx* c) {
    const uint32_t flags = (uint32_t)arg0(c);
    const size_t n = (size_t)arg1(c);
    uint64_t g = g_guest_heap.alloc(n ? n : 1, (flags & 0x40u) != 0);  // GMEM_ZEROINIT=0x40
    ret0(c, g);
}
void shim_KERNEL32_GlobalFree(X64Ctx* c) {
    uint64_t a = arg0(c);
    if (a && g_guest_heap.owns(a)) g_guest_heap.free_block(a);
    ret0(c, 0);
}
void shim_KERNEL32_GlobalLock(X64Ctx* c) { ret0(c, arg0(c)); }   // 句柄即指针（GMEM_FIXED 语义）
void shim_KERNEL32_GlobalUnlock(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_KERNEL32_GlobalSize(X64Ctx* c) {
    uint64_t a = arg0(c);
    ret0(c, a ? (uint64_t)g_guest_heap.requested(a) : 0);
}

// ---------------- 等待 / 信号量 ----------------
void shim_KERNEL32_WaitForSingleObjectEx(X64Ctx* c) { (void)c; ret0(c, 0); }  // 无真线程：视为已满足
void shim_KERNEL32_CreateSemaphoreW(X64Ctx* c) {
    static uint64_t h = 0x720000000ULL;
    ret0(c, h++);
}
void shim_KERNEL32_ReleaseSemaphore(X64Ctx* c) {
    if (arg2(c)) mem_write<uint32_t>(c, arg2(c), 0);   // lpPreviousCount
    ret0(c, 1);
}

// ---------------- 系统信息 / 环境 ----------------
void shim_KERNEL32_IsWow64Process(X64Ctx* c) {
    if (arg1(c)) mem_write<int32_t>(c, arg1(c), 0);
    ret0(c, 1);
}
void shim_KERNEL32_GlobalMemoryStatusEx(X64Ctx* c) {
    // MEMORYSTATUSEX：dwLength(0) dwMemoryLoad(4) ullTotalPhys(8) ullAvailPhys(16)
    // ullTotalPageFile(24) ullAvailPageFile(32) ullTotalVirtual(40) ullAvailVirtual(48) ullAvailExtendedVirtual(56)
    const uint64_t p = arg0(c);
    if (p) {
        const uint64_t gb = 1024ULL * 1024 * 1024;
        mem_write<uint32_t>(c, p + 0, 64);
        mem_write<uint32_t>(c, p + 4, 40);                 // 40% 用量
        mem_write<uint64_t>(c, p + 8, 4 * gb);
        mem_write<uint64_t>(c, p + 16, 2 * gb);
        mem_write<uint64_t>(c, p + 24, 8 * gb);
        mem_write<uint64_t>(c, p + 32, 4 * gb);
        mem_write<uint64_t>(c, p + 40, 1ULL << 47);
        mem_write<uint64_t>(c, p + 48, 1ULL << 46);
        mem_write<uint64_t>(c, p + 56, 0);
    }
    ret0(c, 1);
}
void shim_KERNEL32_GetNativeSystemInfo(X64Ctx* c) { shim_KERNEL32_GetSystemInfo(c); }
void shim_KERNEL32_SetThreadExecutionState(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_KERNEL32_SetErrorMode(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_KERNEL32_GetLogicalDrives(X64Ctx* c) { (void)c; ret0(c, 1); }  // 只有 C:
void shim_KERNEL32_MulDiv(X64Ctx* c) {
    const int32_t a = (int32_t)arg0(c), b = (int32_t)arg1(c), d = (int32_t)arg2(c);
    if (d == 0) { ret0(c, (uint64_t)(int64_t)-1); return; }
    const long long v = ((long long)a * (long long)b + d / 2) / d;
    ret0(c, (uint64_t)(int64_t)v);
}
void shim_KERNEL32_AreFileApisANSI(X64Ctx* c) { (void)c; ret0(c, 1); }
// FormatMessageW/A：以前一律返回 0（"如实失败"），结果 SDL 的错误消息全是空串。
// 链路是：SDL 的 SetError(0x140c15800) 先 GetLastError() 拿码，再 FormatMessageW 取文本；
// 我们返回 0 -> 文本为空 -> SDL_GetError() 返回空串 ->
//   TaskDialog 的内容只剩前缀 `content="Could not create window: "`，
// 后半截（真正的失败原因）永久丢失。这条空串挡住了好几轮诊断，必须先打通。
//
// 注意 GetLastError 本身仍恒返回 0（ERROR_SUCCESS），所以这里能给出的是
// "no error" 一类文本 —— 那本身就是结论：**失败的 API 没有设过错误码**，
// 说明失败发生在我们自己的垫片里（它们不设 LastError），不是 Windows 语义的失败。
static const char* mew_format_windows_error(uint32_t id) {
    switch (id) {
        case 0:    return "no error (GetLastError()=0)";
        case 2:    return "The system cannot find the file specified.";
        case 3:    return "The system cannot find the path specified.";
        case 5:    return "Access is denied.";
        case 6:    return "The handle is invalid.";
        case 8:    return "Not enough memory resources are available.";
        case 14:   return "The system cannot find the drive specified.";
        case 87:   return "The parameter is incorrect.";
        case 126:  return "The specified module could not be found.";
        case 127:  return "The specified procedure could not be found.";
        case 1400: return "Invalid window handle.";
        case 1407: return "Cannot find window class.";
        case 1418: return "This hook procedure can only be set globally.";
        default:   break;
    }
    return nullptr;
}

void shim_KERNEL32_FormatMessageW(X64Ctx* c) {
    // FormatMessageW(dwFlags, lpSource, dwMessageId, dwLanguageId, lpBuffer, nSize, Arguments)
    const uint32_t flags = (uint32_t)arg0(c);
    const uint32_t msgid = (uint32_t)arg2(c);
    const uint64_t out   = arg4(c);   // 第 5 参：lpBuffer（栈上）
    const uint32_t cap   = (uint32_t)arg5(c);
    const bool allocate  = (flags & 0x100u) != 0;   // FORMAT_MESSAGE_ALLOCATE_BUFFER
    static int traced = 0;
    if (traced++ < 24)
        std::fprintf(stderr,
                     "[shim] FormatMessageW(flags=0x%x id=%u cap=%u alloc=%d) caller=0x%llx\n",
                     flags, msgid, cap, (int)allocate, (unsigned long long)cur_fn_va());

    // 组一条文本：已知码用系统原文，未知码给 "Unknown error (N)"，
    // 这样 SDL_GetError() 至少能带出错误码，不再是空串。
    char text[128];
    const char* known = mew_format_windows_error(msgid);
    if (known) std::snprintf(text, sizeof(text), "%s", known);
    else       std::snprintf(text, sizeof(text), "Unknown error (%u)", msgid);
    const size_t units = std::strlen(text) + 1;

    if (allocate) {
        // lpBuffer 是 `WCHAR**`：分配一块 guest 内存，把指针写回 *lpBuffer
        const uint64_t buf = guest_alloc(c, units * 2);
        if (!buf) { ret0(c, 0); return; }
        uint16_t* p = (uint16_t*)guest_ptr_from_ctx(c, buf);
        for (size_t i = 0; i < units; ++i) p[i] = (uint16_t)(unsigned char)text[i];
        if (out) mem_write<uint64_t>(c, out, buf);
        ret0(c, (uint64_t)(units - 1));
        return;
    }
    if (!out || cap < units) { ret0(c, 0); return; }
    uint16_t* p = (uint16_t*)guest_ptr_from_ctx(c, out);
    for (size_t i = 0; i < units; ++i) p[i] = (uint16_t)(unsigned char)text[i];
    ret0(c, (uint64_t)(units - 1));   // 返回写入的字符数，不含 NUL
}

void shim_KERNEL32_FormatMessageA(X64Ctx* c) {
    // ANSI 版：语义同上，只是按 char 写。
    const uint32_t msgid = (uint32_t)arg2(c);
    const uint64_t out   = arg4(c);
    const uint32_t cap   = (uint32_t)arg5(c);
    char text[128];
    const char* known = mew_format_windows_error(msgid);
    if (known) std::snprintf(text, sizeof(text), "%s", known);
    else       std::snprintf(text, sizeof(text), "Unknown error (%u)", msgid);
    const size_t n = std::strlen(text) + 1;
    if (!out || cap < n) { ret0(c, 0); return; }
    std::memcpy(guest_ptr_from_ctx(c, out), text, n);
    ret0(c, (uint64_t)(n - 1));
}
// 环境变量：只提供 SDL3 的 hint 系统需要的那一个 —— SDL_VIDEO_DRIVER。
// 为什么必须给：SDL_GetHint 最终走 SDL_getenv -> 这里；而每个 video driver 的
// CreateDevice 第一步（0x140c7d320）就是「读 SDL_VIDEO_DRIVER，判断是不是自己」，
// hint 不存在时它返回 0，调用方立刻 `test al,al; je 失败返回 0`。
// 结果就是**所有** driver 都被拒、_this 永远为 0、SDL_CreateWindow 永远失败。
// 指定 windows 让 SDL 直接选 Windows driver —— 三个 driver（windows/offscreen/
// dummy）里只有它带 WGL，引擎要的是 OpenGL。
// 其余变量保持「如实不存在」（引擎自己不读任何环境变量，前面已查证）。
// 环境变量转发开关（run 46155264395 之后需要）。
// 背景：垫片以前把除 SDL_VIDEO_DRIVER 以外的环境变量一律报「不存在」，所以 CI 里
// 设 SDL_RENDER_DRIVER / SDL_LOGGING 根本进不到 guest，SDL 后端选择无法实验。
// 现在只在 MEW_PASS_ENV 显式给出前缀表时才转发（例如 MEW_PASS_ENV=SDL_），
// 默认空 = 一个都不透传，行为与旧版逐字一致，不会把宿主信息漏进 guest。
static bool env_passthrough(const char* name) {
    const char* list = std::getenv("MEW_PASS_ENV");
    if (!list || !*list || !name || !*name) return false;
    const size_t nl = std::strlen(name);
    for (const char* p = list; *p; ) {
        const char* comma = std::strchr(p, ',');
        const size_t len = comma ? (size_t)(comma - p) : std::strlen(p);
        if (len && len <= nl && std::strncmp(p, name, len) == 0) return true;
        if (!comma) break;
        p = comma + 1;
    }
    return false;
}

void shim_KERNEL32_GetEnvironmentVariableW(X64Ctx* c) {
    const std::string name = guest_wstr(c, arg0(c));
    const uint64_t buf = arg1(c);
    const uint32_t cap = (uint32_t)arg2(c);
    const char* val = nullptr;
    std::string env_storage;
    if (env_passthrough(name.c_str())) {
        if (const char* e = std::getenv(name.c_str())) { env_storage = e; val = env_storage.c_str(); }
    }
    if (!val && name == "SDL_VIDEO_DRIVER") val = "windows";  // 默认仍是 windows（引擎要 WGL）
    static int traced = 0;
    if (traced++ < 16)
        std::fprintf(stderr, "[shim] GetEnvironmentVariableW(\"%s\",cap=%u) -> %s\n",
                     name.c_str(), cap, val ? val : "<none>");
    if (!val) { ret0(c, 0); return; }
    const std::string v(val);
    const size_t need = v.size() + 1;
    if (buf && cap >= need && guest_mapped(buf, need * 2)) {
        uint16_t* p = (uint16_t*)guest_ptr_from_ctx(c, buf);
        for (size_t i = 0; i < v.size(); ++i) p[i] = (uint16_t)(unsigned char)v[i];
        p[v.size()] = 0;
        ret0(c, (uint64_t)v.size());
        return;
    }
    ret0(c, (uint64_t)need);
}
void shim_KERNEL32_GetEnvironmentVariableA(X64Ctx* c) {
    std::string name;
    if (arg0(c) && guest_mapped(arg0(c), 1)) {
        const char* p = (const char*)guest_ptr_from_ctx(c, arg0(c));
        for (size_t i = 0; i < 260 && p[i]; ++i) name.push_back(p[i]);
    }
    const uint64_t buf = arg1(c);
    const uint32_t cap = (uint32_t)arg2(c);
    const char* val = nullptr;
    std::string env_storage;
    if (env_passthrough(name.c_str())) {
        if (const char* e = std::getenv(name.c_str())) { env_storage = e; val = env_storage.c_str(); }
    }
    if (!val && name == "SDL_VIDEO_DRIVER") val = "windows";  // 默认仍是 windows（引擎要 WGL）
    static int traced = 0;
    if (traced++ < 16)
        std::fprintf(stderr, "[shim] GetEnvironmentVariableA(\"%s\",cap=%u) -> %s\n",
                     name.c_str(), cap, val ? val : "<none>");
    if (!val) { ret0(c, 0); return; }
    const std::string v(val);
    const size_t need = v.size() + 1;
    if (buf && cap >= need && guest_mapped(buf, need)) {
        std::memcpy(guest_ptr_from_ctx(c, buf), v.c_str(), need);
        ret0(c, (uint64_t)v.size());
        return;
    }
    ret0(c, (uint64_t)need);
}

void shim_KERNEL32_SetEnvironmentVariableW(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_KERNEL32_SetEnvironmentVariableA(X64Ctx* c) { (void)c; ret0(c, 1); }

// ---------------- 控制台（失败要如实，不能假装写成功） ----------------
void shim_KERNEL32_WriteConsoleW(X64Ctx* c) {
    // 以前是纯 no-op（返回 0）。SDL3 的 Windows 构建在「有控制台」的判定下会把
    // SDL_Log 走 WriteConsoleW 而不是 stderr，那条路一直丢——run 46156655665 就是
    // 用来确认到底走哪条的。这里按 UTF-16 计数缓冲转 UTF-8 落到宿主 stderr，
    // 并限 256 KB，避免刷屏（stderr 已有 4 MB 预算，这条是独立通道）。
    const uint64_t buf = arg1(c);
    const uint32_t chars = (uint32_t)arg2(c);
    const uint64_t wrote_ptr = arg3(c);
    static uint64_t left = 256ull << 10;
    uint32_t done = 0;
    if (buf && chars && guest_mapped(buf, (size_t)chars * 2)) {
        std::string out;
        out.reserve((size_t)chars);
        for (uint32_t i = 0; i < chars && out.size() < left; ++i) {
            const uint32_t u = mem_read<uint16_t>(c, buf + (uint64_t)i * 2);
            if (u < 0x80) out.push_back((char)u);
            else if (u < 0x800) {
                out.push_back((char)(0xC0 | (u >> 6)));
                out.push_back((char)(0x80 | (u & 0x3F)));
            } else {
                out.push_back((char)(0xE0 | (u >> 12)));
                out.push_back((char)(0x80 | ((u >> 6) & 0x3F)));
                out.push_back((char)(0x80 | (u & 0x3F)));
            }
        }
        if (out.size() > left) out.resize((size_t)left);
        if (!out.empty()) {
            std::fwrite(out.data(), 1, out.size(), stderr);
            std::fflush(stderr);
            left -= out.size();
        }
        done = chars;
    }
    if (wrote_ptr) mem_write<uint32_t>(c, wrote_ptr, done);
    ret0(c, 1);
}
void shim_KERNEL32_GetConsoleMode(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_KERNEL32_SetStdHandle(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_KERNEL32_AttachConsole(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_KERNEL32_SetConsoleCtrlHandler(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_KERNEL32_ReadConsoleW(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_KERNEL32_GetConsoleOutputCP(X64Ctx* c) { (void)c; ret0(c, 65001); }

// ---------------- 杂项 ----------------
void shim_KERNEL32_InitializeCriticalSectionEx(X64Ctx* c) { shim_KERNEL32_InitializeCriticalSectionAndSpinCount(c); }
void shim_KERNEL32_ExitThread(X64Ctx* c) {
    std::fprintf(stderr, "[shim] ExitThread(%u)\n", (unsigned)arg0(c));
    {
        static int thr_logged = 0;
        const bool wrk = is_guest_worker_thread();
        const bool rt = real_threads();
        if (thr_logged++ < 20)
            std::fprintf(stderr, "[thr] ExitThread caller=0x%llx worker=%d real_threads=%d -> %s\n",
                         (unsigned long long)cur_fn_va(), wrk ? 1 : 0, rt ? 1 : 0,
                         (rt && wrk) ? "pthread_exit" : "std::exit");
        std::fflush(stderr);
    }
    // 真线程模式下只有「在 worker 线程里调用」才 pthread_exit；
    // 主线程上仍是老行为（把整个进程带走），避免改变既有路径。
    if (real_threads() && is_guest_worker_thread()) {
        std::fprintf(stderr, "[shim] ExitThread -> guest_thread_finish(%u) [worker=1]\n", (unsigned)arg0(c));
        std::fflush(stderr);
        guest_thread_finish((uint32_t)arg0(c));
    }
    std::fprintf(stderr, "[shim] ExitThread -> std::exit(%u) [worker=0 real_threads=%d]\n",
                 (unsigned)arg0(c), real_threads() ? 1 : 0);
    std::fflush(stderr);
    std::exit((int)arg0(c));
}
void shim_KERNEL32_AddVectoredExceptionHandler(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_KERNEL32_RemoveVectoredExceptionHandler(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_KERNEL32_RtlCaptureStackBackTrace(X64Ctx* c) { (void)c; ret0(c, 0); }

// ---------------- locale（初始化路径会调；给稳定的 en-US 子集） ----------------
namespace {
const char* locale_value(uint32_t type) {
    switch (type) {
        case 0x59:   return "ENG";                    // LOCALE_SISO639LANGNAME
        case 0x5A:   return "USA";                    // LOCALE_SISO3166CTRYNAME
        case 0x5C:   return "en-US";                  // LOCALE_SNAME
        case 0x0C:   return ",";                      // LOCALE_SLIST
        case 0x0D:   return "0";                      // LOCALE_IMEASURE（0=美制）
        case 0x0E:   return ".";                      // LOCALE_SDECIMAL
        case 0x0F:   return ",";                      // LOCALE_STHOUSAND
        case 0x11:   return "2";                      // LOCALE_IDIGITS
        case 0x12:   return "1";                      // LOCALE_ILZERO
        case 0x1D:   return "/";                      // LOCALE_SDATE
        case 0x1E:   return ":";                      // LOCALE_STIME
        case 0x1F:   return "M/d/yyyy";               // LOCALE_SSHORTDATE
        case 0x20:   return "dddd, MMMM d, yyyy";     // LOCALE_SLONGDATE
        case 0x31:   return "AM";                     // LOCALE_S1159
        case 0x32:   return "PM";                     // LOCALE_S2359
        case 0x50:   return "+";                      // LOCALE_SPOSITIVESIGN
        case 0x51:   return "-";                      // LOCALE_SNEGATIVESIGN
        case 0x1001: return "English";                // LOCALE_SENGLANGUAGE
        case 0x1002: return "United States";          // LOCALE_SENGCOUNTRY
        case 0x1003: return "h:mm:ss tt";             // LOCALE_STIMEFORMAT
        case 0x1004: return "MMMM d, yyyy";           // LOCALE_SLONGDATE（旧名）
        // 货币一族（run 45993665762 的 16 条 GetLocaleInfoEx 采样里出现过这些）
        case 0x14:   return "$";                      // LOCALE_SCURRENCY
        case 0x15:   return "USD";                    // LOCALE_SINTLSYMBOL
        case 0x16:   return ".";                      // LOCALE_SMONDECIMALSEP
        case 0x17:   return ",";                      // LOCALE_SMONTHOUSANDSEP
        case 0x18:   return "3;0";                    // LOCALE_SMONGROUPING
        default:     return "";
    }
}
// LOCALE_RETURN_NUMBER(0x20000000)：数值型 LCType 要往 lpLCData 写一个 **DWORD** 并返回 2，
// 不是写字符串。run 45993665762 里 CRT 问过 0x20001004 / 0x2000001a（各 1 次），
// 而旧实现一律走字符串路径：locale_value() 返回空串 → 写一个 NUL、返回 1，
// 调用方读出来的「货币小数位」永远是 0 而不是 2。
// 返回值取一组足以让 ucrt 正常工作的数：货币/整数小数位=2、前导零/公历=1、其余 0。
bool write_locale_number(X64Ctx* c, uint32_t type, uint64_t buf, int cch) {
    uint32_t v = 0;
    switch (type & ~0x20000000u) {
        case 0x11:   // LOCALE_IDIGITS
        case 0x19:   // LOCALE_ICURRDIGITS
        case 0x1A:   // LOCALE_IINTLCURRDIGITS
            v = 2;
            break;
        case 0x12:   // LOCALE_ILZERO
        case 0x1009: // LOCALE_ICALENDARTYPE（1 = 公历）
            v = 1;
            break;
        default:
            v = 0;
            break;
    }
    if (!buf || cch <= 0) return false;           // 只问长度：调用方看返回的 2
    if (cch < 2 || !guest_mapped(buf, 4)) return false;
    std::memcpy(guest_ptr_from_ctx(c, buf), &v, 4);
    return true;
}
void write_utf16(X64Ctx* c, uint64_t dst, const char* s) {
    uint16_t* p = (uint16_t*)guest_ptr_from_ctx(c, dst);
    size_t i = 0;
    for (; s[i]; ++i) p[i] = (uint16_t)(unsigned char)s[i];
    p[i] = 0;
}
}  // namespace

void shim_KERNEL32_GetLocaleInfoW(X64Ctx* c) {
    const uint32_t type = (uint32_t)arg1(c);
    const uint64_t buf = arg2(c);
    const int cch = (int)arg3(c);
    if (type & 0x20000000u) {   // LOCALE_RETURN_NUMBER
        write_locale_number(c, type, buf, cch);
        ret0(c, 2);
        return;
    }
    const char* v = locale_value(type);
    const int need = (int)std::strlen(v) + 1;
    if (!buf || cch == 0) { ret0(c, (uint64_t)need); return; }
    if (cch < need) { ret0(c, 0); return; }
    write_utf16(c, buf, v);
    ret0(c, (uint64_t)need);
}
void shim_KERNEL32_GetLocaleInfoA(X64Ctx* c) {
    const uint32_t type = (uint32_t)arg1(c);
    const uint64_t buf = arg2(c);
    const int cch = (int)arg3(c);
    if (type & 0x20000000u) {   // LOCALE_RETURN_NUMBER（A/W 一样返回 DWORD）
        write_locale_number(c, type, buf, cch);
        ret0(c, 2);
        return;
    }
    const char* v = locale_value(type);
    const int need = (int)std::strlen(v) + 1;
    if (!buf || cch == 0) { ret0(c, (uint64_t)need); return; }
    if (cch < need) { ret0(c, 0); return; }
    std::memcpy(guest_ptr_from_ctx(c, buf), v, (size_t)need);
    ret0(c, (uint64_t)need);
}
// GetLocaleInfoEx(lpLocaleName, LCType, lpLCData, cchData)：与 W 版只差第一个参数
// 是 locale **名字** 而不是 LCID，所以不能直接转调 GetLocaleInfoW（那会把一个指针
// 当 LCID 读，返回错的字符串）。按 arg2/arg3/arg4 取类型和缓冲区，复用 locale_value。
// 另外：这个函数以前**没有进 lookup_api**，所以 CRT 的 GetProcAddress("GetLocaleInfoEx")
// 一直返回 0（run 45985646254 的 unmapped 清单里就有它）。
void shim_KERNEL32_GetLocaleInfoEx(X64Ctx* c) {
    // 参数映射必须按 Win64 顺序：rcx=localeName, rdx=LCType, r8=lpLCData, r9=cchData。
    // 第一次实现把三个参数整体错位了一格（type 取 r8、buf 取 r9、cch 取栈上第 5 个），
    // 于是 buf 变成了 r9 的垃圾值，write_utf16 往地址 0x2 写 → SIGSEGV
    // （run 45993665762：`[CRASH] signal=11 fault=0x2` 落在这个垫片 +0xb4）。
    const uint32_t type = (uint32_t)arg1(c);
    const uint64_t buf = arg2(c);
    const int cch = (int)arg3(c);
    if (type & 0x20000000u) {   // LOCALE_RETURN_NUMBER
        write_locale_number(c, type, buf, cch);
        ret0(c, 2);
        return;
    }
    const char* v = locale_value(type);
    const int need = (int)std::strlen(v) + 1;
    if (!buf || cch <= 0) { ret0(c, (uint64_t)need); return; }   // 只问所需长度
    if (cch < need) { ret0(c, 0); return; }
    // 兜底：写之前确认目标确实可写。这个垫片以前没注册、调用方一直拿到 0 自己降级，
    // 一旦接上就会用它给的指针直接写，参数不对就是野写。
    if (!guest_mapped(buf, (uint64_t)need * 2)) {
        static int logged = 0;
        if (logged++ < 5)
            std::fprintf(stderr, "[shim] GetLocaleInfoEx 目标不可写 buf=0x%llx need=%d，返回失败\n",
                         (unsigned long long)buf, need);
        ret0(c, 0);
        return;
    }
    write_utf16(c, buf, v);
    ret0(c, (uint64_t)need);
}

// CompareString*：按码点序比较，返回 1/2/3（CSTR_LESS/EQUAL/GREATER）
namespace {
int compare_units(const uint16_t* a, int an, const uint16_t* b, int bn) {
    int i = 0;
    for (; i < an && i < bn; ++i) {
        if (a[i] != b[i]) return a[i] < b[i] ? 1 : 3;
    }
    if (an == bn) return 2;
    return an < bn ? 1 : 3;
}
}  // namespace
void shim_KERNEL32_CompareStringW(X64Ctx* c) {
    const uint64_t sa = arg2(c), sb = arg4(c);
    const int na = (int)arg3(c), nb = (int)arg5(c);
    if (!sa || !sb) { ret0(c, 0); return; }
    const uint16_t* a = (const uint16_t*)guest_ptr_from_ctx(c, sa);
    const uint16_t* b = (const uint16_t*)guest_ptr_from_ctx(c, sb);
    int an = na, bn = nb;
    if (an < 0) { an = 0; while (a[an]) ++an; }
    if (bn < 0) { bn = 0; while (b[bn]) ++bn; }
    ret0(c, (uint64_t)compare_units(a, an, b, bn));
}
void shim_KERNEL32_CompareStringEx(X64Ctx* c) {
    // (name, flags, s1, n1, s2, n2, version, reserved, param) —— 前 6 个参数位置一致
    const uint64_t sa = arg2(c), sb = arg4(c);
    const int na = (int)arg3(c), nb = (int)arg5(c);
    if (!sa || !sb) { ret0(c, 0); return; }
    const uint16_t* a = (const uint16_t*)guest_ptr_from_ctx(c, sa);
    const uint16_t* b = (const uint16_t*)guest_ptr_from_ctx(c, sb);
    int an = na, bn = nb;
    if (an < 0) { an = 0; while (a[an]) ++an; }
    if (bn < 0) { bn = 0; while (b[bn]) ++bn; }
    ret0(c, (uint64_t)compare_units(a, an, b, bn));
}
void shim_KERNEL32_CompareStringA(X64Ctx* c) {
    const uint64_t sa = arg2(c), sb = arg4(c);
    const int na = (int)arg3(c), nb = (int)arg5(c);
    if (!sa || !sb) { ret0(c, 0); return; }
    const char* a = (const char*)guest_ptr_from_ctx(c, sa);
    const char* b = (const char*)guest_ptr_from_ctx(c, sb);
    int an = na, bn = nb;
    if (an < 0) { an = 0; while (a[an]) ++an; }
    if (bn < 0) { bn = 0; while (b[bn]) ++bn; }
    const int n = an < bn ? an : bn;
    int cmp = 2;
    for (int i = 0; i < n; ++i) {
        if (a[i] != b[i]) { cmp = (a[i] < b[i]) ? 1 : 3; break; }
    }
    if (cmp == 2 && an != bn) cmp = an < bn ? 1 : 3;
    ret0(c, (uint64_t)cmp);
}
void shim_KERNEL32_LCMapStringEx(X64Ctx* c) { (void)c; ret0(c, 0); }   // 如实失败

// ---------------- USER32 / GDI32：假窗口 + 有界消息循环（阶段 A） ----------------
// 依据见 Mewgenics-方案二-窗口与GL垫片设计-2026-11-27.md：
//   * 导入表里没有 SDL3.dll —— SDL 静态链进游戏，窗口仍走 USER32；
//   * 没有 wglCreateContext —— GL 入口靠 LoadLibraryW("opengl32.dll") +
//     GetProcAddress("wglCreateContext") 动态取，所以 wgl 的接入点是 KERNEL32
//     的动态加载垫片，不是导入表。
// 阶段 A 只做「假窗口 + 有界消息循环」：让引擎初始化跑穿、跑到资源加载，
// 跑满 MEW_MAX_FRAMES（默认 60）后投递 WM_QUIT 让引擎自己退出，
// 这样能拿到退出路径的日志，不必再靠 timeout 杀进程。
namespace {
constexpr uint64_t kFakeHwnd = 0x10001;
constexpr uint64_t kFakeHdc  = 0x20001;
constexpr uint32_t WM_PAINT_  = 0x000F;
constexpr uint32_t WM_TIMER_  = 0x0113;
constexpr uint32_t WM_QUIT_   = 0x0012;
constexpr uint32_t WM_CLOSE_  = 0x0010;

struct WinState { int w; int h; int frames; bool quit_sent; const char* title; };
WinState& win() {
    static WinState s = {1280, 720, 0, false, ""};
    return s;
}
int max_frames() {
    static int v = -1;
    if (v < 0) {
        const char* e = std::getenv("MEW_MAX_FRAMES");
        v = e ? std::atoi(e) : 60;
        if (v <= 0) v = 60;
    }
    return v;
}
// MSG（x64，48 字节）：hwnd(0) message(8) wParam(16) lParam(24) time(32) pt(36,40) lPrivate(44)
void fill_msg(X64Ctx* c, uint64_t dst, uint32_t msg) {
    if (!dst) return;
    std::memset(guest_ptr_from_ctx(c, dst), 0, 48);
    mem_write<uint64_t>(c, dst + 0, kFakeHwnd);
    mem_write<uint32_t>(c, dst + 8, msg);
    mem_write<uint32_t>(c, dst + 32, (uint32_t)(win().frames * 16));
}
void fill_rect(X64Ctx* c, uint64_t dst, int l, int t, int r, int b) {
    if (!dst) return;
    mem_write<int32_t>(c, dst + 0, l);
    mem_write<int32_t>(c, dst + 4, t);
    mem_write<int32_t>(c, dst + 8, r);
    mem_write<int32_t>(c, dst + 12, b);
}
}  // namespace

void shim_USER32_CreateWindowExW(X64Ctx* c) { mew_api_hit("CreateWindowExW");
    const int w = (int)arg6(c), h = (int)arg7(c);
    if (w > 0) win().w = w;
    if (h > 0) win().h = h;
    win().title = (const char*)guest_ptr_from_ctx(c, arg2(c));
    // 带 caller：建窗失败时能立刻区分「SDL 在 WIN_CreateWindow 里建的」还是
    // 「引擎自己走动态表建的」（前者 caller 在 0x140c8xxxx 的 SDL 区，后者在 0x1409bxxxx）。
    // arg6/arg7 原值可能是 0（尺寸走 SetWindowPos），而 win().w/h 是**持久化**的上一只
    // 窗口尺寸 —— 只打 win().w/h 会让「w=1280 h=720」这种行看着像本次真尺寸，实际可能是残留。
    // 两个值分开打，以后不再拿陈旧值当判据。
    std::fprintf(stderr, "[shim] CreateWindowExW(arg=%dx%d state=%dx%d title=%s) -> hwnd=0x%llx caller=0x%llx\n",
                 w, h, win().w, win().h, win().title ? win().title : "(n/a)",
                 (unsigned long long)kFakeHwnd, (unsigned long long)cur_fn_va());
    ret0(c, kFakeHwnd);
}
void shim_USER32_CreateWindowExA(X64Ctx* c) { shim_USER32_CreateWindowExW(c); }
void shim_USER32_RegisterClassW(X64Ctx* c) {
    const uint64_t cls = arg0(c);
    static int logged = 0;
    if (logged++ < 4 && cls && guest_mapped(cls, 72)) {
        const uint64_t proc = mem_read<uint64_t>(c, cls + 8);
        const uint64_t name = mem_read<uint64_t>(c, cls + 64);
        std::fprintf(stderr, "[wndproc] RegisterClassW cls=0x%llx lpfnWndProc=0x%llx name_ptr=0x%llx caller=0x%llx\n",
                     (unsigned long long)cls, (unsigned long long)proc,
                     (unsigned long long)name, (unsigned long long)cur_fn_va());
    }
    ret0(c, 1);
}
void shim_USER32_RegisterClassExW(X64Ctx* c) { mew_api_hit("RegisterClassExW");
    const uint64_t cls = arg0(c);
    static int logged = 0;
    if (logged++ < 4 && cls && guest_mapped(cls, 80)) {
        const uint64_t proc = mem_read<uint64_t>(c, cls + 8);
        const uint64_t name = mem_read<uint64_t>(c, cls + 64);
        std::fprintf(stderr, "[wndproc] RegisterClassExW cls=0x%llx lpfnWndProc=0x%llx name_ptr=0x%llx caller=0x%llx\n",
                     (unsigned long long)cls, (unsigned long long)proc,
                     (unsigned long long)name, (unsigned long long)cur_fn_va());
    }
    ret0(c, 1);
}
void shim_USER32_RegisterClassA(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_USER32_DestroyWindow(X64Ctx* c) { mew_api_hit("DestroyWindow"); (void)c; ret0(c, 1); }
void shim_USER32_IsWindow(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_USER32_ShowWindow(X64Ctx* c) { mew_api_hit("ShowWindow"); (void)c; ret0(c, 1); }
void shim_USER32_SetWindowPos(X64Ctx* c) { mew_api_hit("SetWindowPos");
    // (hwnd, hWndInsertAfter, x, y, cx, cy, flags)：cx=第 5 个=arg4，cy=第 6 个=arg5
    const int cx = (int)arg4(c), cy = (int)arg5(c);
    if (cx > 0) win().w = cx;
    if (cy > 0) win().h = cy;
    ret0(c, 1);
}
void shim_USER32_GetClientRect(X64Ctx* c) { mew_api_hit("GetClientRect");
    fill_rect(c, arg1(c), 0, 0, win().w, win().h);
    ret0(c, 1);
}
void shim_USER32_GetWindowRect(X64Ctx* c) {
    fill_rect(c, arg1(c), 0, 0, win().w, win().h);
    ret0(c, 1);
}
void shim_USER32_GetDC(X64Ctx* c) { mew_api_hit("GetDC"); (void)c; ret0(c, kFakeHdc); }
void shim_USER32_ReleaseDC(X64Ctx* c) { mew_api_hit("ReleaseDC"); (void)c; ret0(c, 1); }
void shim_USER32_GetForegroundWindow(X64Ctx* c) { (void)c; ret0(c, kFakeHwnd); }
void shim_USER32_GetActiveWindow(X64Ctx* c) { (void)c; ret0(c, kFakeHwnd); }
void shim_USER32_SetForegroundWindow(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_USER32_SetActiveWindow(X64Ctx* c) { (void)c; ret0(c, kFakeHwnd); }
void shim_USER32_EnableWindow(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_USER32_GetWindowLongW(X64Ctx* c) {
    // GWL_STYLE(-16) 给个带 WS_VISIBLE 的普通风格，其余 0
    if ((int)arg1(c) == -16) { ret0(c, 0x10CF0000ULL); return; }
    ret0(c, 0);
}
void shim_USER32_GetWindowLongPtrW(X64Ctx* c) { shim_USER32_GetWindowLongW(c); }
// v100h：nIndex == -4 (GWLP_WNDPROC) 说明引擎在 CreateWindow 之后换窗口过程，
// 不记这一笔就会漏掉真正的 WndProc。纯只读。
static void note_wndproc_swap(const char* api, X64Ctx* c) {
    if ((int32_t)arg1(c) != -4) return;
    static int logged = 0;
    if (logged++ < 8)
        std::fprintf(stderr, "[wndproc] %s hwnd=0x%llx GWLP_WNDPROC -> 0x%llx caller=0x%llx\n",
                     api, (unsigned long long)arg0(c), (unsigned long long)arg2(c),
                     (unsigned long long)cur_fn_va());
}
void shim_USER32_SetWindowLongW(X64Ctx* c) { note_wndproc_swap("SetWindowLongW", c); ret0(c, 0); }
void shim_USER32_SetWindowLongPtrW(X64Ctx* c) { note_wndproc_swap("SetWindowLongPtrW", c); ret0(c, 0); }
void shim_USER32_GetWindowThreadProcessId(X64Ctx* c) {
    if (arg1(c)) mem_write<uint32_t>(c, arg1(c), 1);
    ret0(c, kFakeHwnd);
}
void shim_USER32_GetWindowTextW(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_GetWindowTextA(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_GetWindowTextLengthW(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_SetWindowTextW(X64Ctx* c) { mew_api_hit("SetWindowTextW"); (void)c; ret0(c, 1); }
void shim_USER32_ScreenToClient(X64Ctx* c) { (void)c; ret0(c, 1); }   // 恒等变换
void shim_USER32_ClientToScreen(X64Ctx* c) { (void)c; ret0(c, 1); }

// ---- 消息循环：有界 ----
// PeekMessageW/GetMessageW 每调用一次推进一「帧」，跑满 MEW_MAX_FRAMES 后投 WM_QUIT
void shim_USER32_PeekMessageW(X64Ctx* c) { mew_api_hit("PeekMessageW");
    {
        static int logged = 0;
        if (logged++ < 12)
            std::fprintf(stderr, "[framefn] PeekMessageW caller=0x%llx\n",
                         (unsigned long long)cur_fn_va());
    }
    if (win().frames < max_frames()) {
        win().frames++;
        fill_msg(c, arg0(c), (win().frames % 16 == 0) ? WM_TIMER_ : WM_PAINT_);
        ret0(c, 1);
        return;
    }
    if (!win().quit_sent) {
        win().quit_sent = true;
        fill_msg(c, arg0(c), WM_QUIT_);
        std::fprintf(stderr, "[shim] 消息循环到达 MEW_MAX_FRAMES=%d，投递 WM_QUIT\n",
                     max_frames());
        ret0(c, 1);
        return;
    }
    ret0(c, 0);
}
void shim_USER32_GetMessageW(X64Ctx* c) { mew_api_hit("GetMessageW");
    if (win().frames < max_frames()) {
        win().frames++;
        fill_msg(c, arg0(c), (win().frames % 16 == 0) ? WM_TIMER_ : WM_PAINT_);
        ret0(c, 1);
        return;
    }
    if (!win().quit_sent) {
        win().quit_sent = true;
        fill_msg(c, arg0(c), WM_QUIT_);
        std::fprintf(stderr, "[shim] 消息循环到达 MEW_MAX_FRAMES=%d，投递 WM_QUIT\n",
                     max_frames());
        ret0(c, 1);
        return;
    }
    ret0(c, 0);   // GetMessageW 返回 0 = 收到 WM_QUIT，引擎退出主循环
}
// v103：真投递（默认关闭，MEW_DISPATCH_MSG=1 才生效；本轮只投 WM_PAINT 一种）。
// guest 的 WndProc 是 0x140c083a0（v100 运行时 [wndproc] 双证：RegisterClassExW 写入值
// + SetWindowLongPtrW(hwnd=0x10001, GWLP_WNDPROC) 改成同一个值；静态推的 0x140c75650 作废），
// v103 观测：WndProc 返回值**不能**当「有没有处理」的信号 ——
//   真实 WM_PAINT 的标准实现（BeginPaint→画→EndPaint）返回 0，DefWindowProc(WM_PAINT) 也返回 0，
//   两者返回值和都一样，用它判读会得出完全相反的结论。
// 改用三个垫片侧计数在 dispatch 前后取差值：
//   defproc_delta == 0 → 它自己处理了；== 1 → 它转给了默认过程
//   beginpaint/endpaint delta > 0 → WM_PAINT 真的被画了
// 例外是 WM_CREATE：rax == 0xffffffff… 表示「拒绝创建」，那里的返回值有语义。
static std::atomic<uint64_t> g_v103_defproc{0};
static std::atomic<uint64_t> g_v103_beginpaint{0};
static std::atomic<uint64_t> g_v103_endpaint{0};

// 调用方式与 EnumDisplayMonitors 一致：栈上压 0 哨兵 → 设 rcx/rdx/r8/r9 → dispatch_indirect。
void shim_USER32_DispatchMessageW(X64Ctx* c) { mew_api_hit("DispatchMessageW");
    static const bool on = []() {
        const char* e = std::getenv("MEW_DISPATCH_MSG");
        return e && e[0] == '1';
    }();
    const uint64_t msg_va = arg0(c);
    if (!on || !msg_va || !guest_mapped(msg_va, 48)) { ret0(c, 0); return; }
    // 递归闸门：0x140c083a0 体内 0x140c08833 处有一条 GetMessageW 调用（嵌套消息泵）。
    // 如果 WM_PAINT 走到的分支会进那个泵，那么「在 DispatchMessageW 里直接调 WndProc」
    // 就会自己再泵一次消息 → 无限递归。这里只放第一跳，深度>0 一律按未处理返回。
    static thread_local int disp_depth = 0;
    if (disp_depth > 0) {
        static int rec_n = 0;
        if (rec_n++ < 5)
            std::fprintf(stderr, "[dispatch] RECURSION-GUARD msg=0x%x depth=%d (不再投递)\n",
                         (unsigned)mem_read<uint32_t>(c, msg_va + 8), disp_depth);
        ret0(c, 0); return;
    }
    const uint64_t hwnd = mem_read<uint64_t>(c, msg_va + 0);
    const uint32_t msg  = mem_read<uint32_t>(c, msg_va + 8);
    const uint64_t wp   = mem_read<uint64_t>(c, msg_va + 16);
    const uint64_t lp   = mem_read<uint64_t>(c, msg_va + 24);
    if (msg != 0x000Fu) { ret0(c, 0); return; }   // v103 第一版只投 WM_PAINT
    const uint64_t dp0 = g_v103_defproc.load(std::memory_order_relaxed);
    const uint64_t bp0 = g_v103_beginpaint.load(std::memory_order_relaxed);
    const uint64_t ep0 = g_v103_endpaint.load(std::memory_order_relaxed);
    const uint64_t saved = c->rsp;
    c->rsp -= 8;
    mem_write<uint64_t>(c, c->rsp, 0);            // ret 哨兵：lift 的 ret 是 rsp+=8;return 回宿主
    c->rcx = hwnd;
    c->rdx = (uint64_t)msg;
    c->r8  = wp;
    c->r9  = lp;
    ++disp_depth;
    dispatch_indirect(0x140c083a0ULL, c);
    --disp_depth;
    const uint64_t wret = c->rax;                 // 返回值本身不作信号（见上方注释），只记录
    const long long delta = (long long)(c->rsp - saved);
    const uint64_t d_def  = g_v103_defproc.load(std::memory_order_relaxed)    - dp0;
    const uint64_t d_beg  = g_v103_beginpaint.load(std::memory_order_relaxed) - bp0;
    const uint64_t d_end  = g_v103_endpaint.load(std::memory_order_relaxed)   - ep0;
    // 打印上限：v100 里 DispatchMessageW 有 67,921 次，每条都打约 13 MB，
    // 既不划算也会拖慢这一轮。前 200 条全打（覆盖 WM_CREATE / 首批 WM_PAINT），
    // 之后每 5,000 条一行摘要；下面两类「异常」行不受上限限制。
    static unsigned long long seen = 0, full = 0, last_sum = 0;
    ++seen;
    if (full < 200) {
        ++full;
        std::fprintf(stderr,
                     "[dispatch] #%llu msg=0x%x hwnd=0x%llx wp=0x%llx lp=0x%llx ret=0x%llx "
                     "defproc_delta=%llu beginpaint_delta=%llu endpaint_delta=%llu "
                     "rsp_in=0x%llx rsp_out=0x%llx delta=%lld expect=0 caller=0x%llx\n",
                     seen, msg, (unsigned long long)hwnd, (unsigned long long)wp, (unsigned long long)lp,
                     (unsigned long long)wret,
                     (unsigned long long)d_def, (unsigned long long)d_beg, (unsigned long long)d_end,
                     (unsigned long long)saved, (unsigned long long)c->rsp, delta,
                     (unsigned long long)cur_fn_va());
    } else if (seen - last_sum >= 5000ull) {
        last_sum = seen;
        std::fprintf(stderr,
                     "[dispatch] summary n=%llu last_msg=0x%x ret=0x%llx "
                     "defproc_delta=%llu beginpaint_delta=%llu endpaint_delta=%llu "
                     "rsp_delta=%lld caller=0x%llx\n",
                     seen, msg, (unsigned long long)wret,
                     (unsigned long long)d_def, (unsigned long long)d_beg, (unsigned long long)d_end,
                     delta, (unsigned long long)cur_fn_va());
    }
    if (d_def == 0 && (d_beg || d_end))
        std::fprintf(stderr, "[dispatch] handled-local msg=0x%x beginpaint=%llu endpaint=%llu\n",
                     msg, (unsigned long long)d_beg, (unsigned long long)d_end);
    if (msg == 0x01u && wret == ~0ull)
        std::fprintf(stderr, "[dispatch] WM_CREATE 被拒绝（rax=-1）\n");
    if (delta != 0)
        std::fprintf(stderr, "[dispatch] MISMATCH rsp_in=0x%llx rsp_out=0x%llx delta=%lld expect=0 (不修补，继续)\n",
                     (unsigned long long)saved, (unsigned long long)c->rsp, delta);
    c->rsp = saved;
    ret0(c, 0);
}
void shim_USER32_TranslateMessage(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_USER32_DefWindowProcW(X64Ctx* c) { g_v103_defproc.fetch_add(1, std::memory_order_relaxed); mew_api_hit("DefWindowProcW"); (void)c; ret0(c, 0); }
void shim_USER32_DefWindowProcA(X64Ctx* c) { g_v103_defproc.fetch_add(1, std::memory_order_relaxed); mew_api_hit("DefWindowProcA"); (void)c; ret0(c, 0); }
void shim_USER32_CallWindowProcW(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_PostMessageW(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_USER32_PostThreadMessageW(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_USER32_SendMessageW(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_SendMessageA(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_GetMessageExtraInfo(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_GetMessageTime(X64Ctx* c) { (void)c; ret0(c, (uint64_t)(win().frames * 16)); }
void shim_USER32_GetMessagePos(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_RegisterWindowMessageA(X64Ctx* c) {
    static uint32_t n = 0xC000;
    ret0(c, n++);
}
void shim_USER32_MessageBoxA(X64Ctx* c) {
    static int logged = 0;
    if (logged++ < 5)
        std::fprintf(stderr, "[shim] MessageBoxA: %s\n",
                     (const char*)guest_ptr_from_ctx(c, arg1(c)));
    ret0(c, 1);
}

// ---------------- COMCTL32：任务对话框（诊断用） ----------------
// SDL3 的 SDL_ShowSimpleMessageBox 在 Windows 上**优先**用 TaskDialogIndirect
// （comctl32 v6，动态 GetProcAddress 取），取不到才回落到自绘的旧消息框
// （WIN_ShowOldMessageBox：CreateCompatibleDC + 512KB 位图 + 模态循环）。
// 这个名字以前不在 lookup_api 里，于是 GetProcAddress 返回 0，SDL 走旧路径——
// run 46047307348 里连续三次 `LoadLibraryW(comctl32) -> GetProcAddress=0
// -> CreateCompatibleDC -> HeapAlloc(524319) -> SleepConditionVariableSRW(INFINITE)
// -> ExitProcess(3)`，就是三次「想弹错误框但弹不出来」，正文一条都没进日志。
//
// 这里给它一个真垫片：把 TASKDIALOGCONFIG 的标题/正文打出来，然后按「点了第一个按钮」
// 立刻返回 S_OK。SDL 因此走 SUCCEEDED 分支，不再进旧消息框、也不再阻塞。
//
// 布局注意（这条是硬事实，别按自然对齐写）：Windows SDK 的 commctrl.h 里
// TASKDIALOGCONFIG 被 `#include <pshpack1.h>` 包着（mingw-w64 的 commctrl.h
// 5168 行 pshpack1 -> 5262 行结构体 -> 5298 行 poppack），SDL3 自己也写了
// `#pragma pack(push, 1)`。所以 x64 下 cbSize = 0xA0（不是自然对齐的 0xB0），
// 字段偏移是：+0x1C pszWindowTitle / +0x2C pszMainInstruction / +0x34 pszContent
// / +0x3C cButtons / +0x64 pszExpandedInformation / +0x84 pszFooter。
// 0x20/0x30/0x38 是自然对齐的偏移，读出来是指针的高半截 + 图标资源 ID，全是垃圾。
// 这里按 cbSize 选布局，并对每个指针做 guest_mapped 校验、取不到就换另一种布局再试。
void shim_COMCTL32_TaskDialogIndirect(X64Ctx* c) {
    // run 46051381022：rcx 指向的是 UTF-16 "ERROR"，不是 TASKDIALOGCONFIG
    // （cbSize 读出来 0x520045 = 'E','R'），说明真正 config 不在 rcx。
    // 所以这里不再假设第一个参数：把 rcx/rdx/r8/r9 四个候选都看一遍，
    // 谁的前 4 字节是 0xA0（pshpack1）或 0xB0（自然对齐）就当 config；
    // 同时把每个候选的前 0x40 字节十六进制打出来，一轮定型。
    const uint64_t cand[4] = { c->rcx, c->rdx, c->r8, c->r9 };
    const char* names[4] = { "rcx", "rdx", "r8", "r9" };
    int best = -1;
    uint64_t cfg = 0;
    uint32_t cb = 0;
    bool packed = true;
    for (int i = 0; i < 4; ++i) {
        if (!cand[i] || !guest_mapped(cand[i], 4)) continue;
        const uint32_t v = mem_read<uint32_t>(c, cand[i]);
        if (v == 0xA0 || v == 0xB0) { best = i; cfg = cand[i]; cb = v; packed = (v == 0xA0); break; }
    }
    for (int i = 0; i < 4; ++i) {
        if (!cand[i] || !guest_mapped(cand[i], 0x40)) {
            std::fprintf(stderr, "[shim] TaskDialogIndirect cand %s=0x%llx <unmapped>\n",
                         names[i], (unsigned long long)cand[i]);
            continue;
        }
        std::fprintf(stderr, "[shim] TaskDialogIndirect cand %s=0x%llx:", names[i],
                     (unsigned long long)cand[i]);
        for (int k = 0; k < 0x40; k += 8)
            std::fprintf(stderr, " %016llx",
                         (unsigned long long)mem_read<uint64_t>(c, cand[i] + (uint64_t)k));
        std::fprintf(stderr, "\n");
    }
    if (best < 0) {
        // 四个都不像 config：仍然按 rcx 走一遍（可能它真是个小 cbSize 变体）
        cfg = cand[0];
        if (cfg && guest_mapped(cfg, 4)) cb = mem_read<uint32_t>(c, cfg);
        std::fprintf(stderr, "[shim] TaskDialogIndirect 未找到 cbSize=0xA0/0xB0 的候选，退回 rcx\n");
    }
    auto rd = [&](uint64_t off) -> uint64_t {
        if (!cfg || !guest_mapped(cfg + off, 8)) return 0;
        return mem_read<uint64_t>(c, cfg + off);
    };
    auto pick = [&](uint64_t poff, uint64_t noff) -> uint64_t {
        uint64_t v = packed ? rd(poff) : rd(noff);
        if (v && guest_mapped(v, 2)) return v;
        uint64_t w = packed ? rd(noff) : rd(poff);
        if (w && guest_mapped(w, 2)) return w;
        return 0;
    };
    const uint64_t title = pick(0x1C, 0x20);
    const uint64_t instr = pick(0x2C, 0x30);
    const uint64_t content = pick(0x34, 0x38);
    const uint64_t expanded = pick(0x64, 0x70);
    const uint64_t footer = pick(0x84, 0x90);
    uint32_t cbuttons = 0;
    if (cfg && guest_mapped(cfg + (packed ? 0x3C : 0x40), 4))
        cbuttons = mem_read<uint32_t>(c, cfg + (packed ? 0x3C : 0x40));
    std::fprintf(stderr,
                 "[shim] TaskDialogIndirect picked=%s cbSize=0x%x packed=%d buttons=%u"
                 " title=\"%s\" content=\"%s\" main=\"%s\" expanded=\"%s\" footer=\"%s\"\n",
                 (best >= 0 ? names[best] : "rcx(fallback)"), cb, (int)packed, cbuttons,
                 title ? guest_wstr(c, title).c_str() : "",
                 content ? guest_wstr(c, content).c_str() : "",
                 instr ? guest_wstr(c, instr).c_str() : "",
                 expanded ? guest_wstr(c, expanded).c_str() : "",
                 footer ? guest_wstr(c, footer).c_str() : "");
    // IDBUTTONINDEX0(=100)：SDL3 用 nButton-100 反查是第几个按钮。
    if (arg1(c)) mem_write<int32_t>(c, arg1(c), 100);
    if (arg2(c)) mem_write<int32_t>(c, arg2(c), 0);
    if (arg3(c)) mem_write<int32_t>(c, arg3(c), 0);
    ret0(c, 0);   // S_OK
}

// ---- 输入：一律「没有按键」 ----
void shim_USER32_GetAsyncKeyState(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_GetKeyState(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_GetKeyboardState(X64Ctx* c) {
    const uint64_t p = arg0(c);
    if (p) std::memset(guest_ptr_from_ctx(c, p), 0, 256);
    ret0(c, 1);
}
void shim_USER32_GetRawInputDeviceList(X64Ctx* c) {
    if (arg1(c)) mem_write<uint32_t>(c, arg1(c), 0);   // 0 个设备
    ret0(c, 0);
}
void shim_USER32_GetRawInputDeviceInfoA(X64Ctx* c) {
    if (arg2(c)) mem_write<uint32_t>(c, arg2(c), 0);
    ret0(c, (uint64_t)-1);
}
void shim_USER32_PtInRect(X64Ctx* c) {
    // BOOL PtInRect(const RECT *lprc, POINT pt) —— pt 是**按值**传的 8 字节（x 低 32、y 高 32）
    const uint64_t r = arg0(c);
    if (!r) { ret0(c, 0); return; }
    const int l = mem_read<int32_t>(c, r + 0), t = mem_read<int32_t>(c, r + 4);
    const int rr = mem_read<int32_t>(c, r + 8), bb = mem_read<int32_t>(c, r + 12);
    const int x = (int)(uint32_t)(arg1(c) & 0xFFFFFFFFu);
    const int y = (int)(uint32_t)(arg1(c) >> 32);
    ret0(c, (x >= l && x < rr && y >= t && y < bb) ? 1 : 0);
}
void shim_USER32_IntersectRect(X64Ctx* c) {
    const uint64_t d = arg0(c), a = arg1(c), b = arg2(c);
    if (!d || !a || !b) { ret0(c, 0); return; }
    int l = std::max(mem_read<int32_t>(c, a + 0), mem_read<int32_t>(c, b + 0));
    int t = std::max(mem_read<int32_t>(c, a + 4), mem_read<int32_t>(c, b + 4));
    int r = std::min(mem_read<int32_t>(c, a + 8), mem_read<int32_t>(c, b + 8));
    int bo = std::min(mem_read<int32_t>(c, a + 12), mem_read<int32_t>(c, b + 12));
    if (r <= l || bo <= t) { fill_rect(c, d, 0, 0, 0, 0); ret0(c, 0); return; }
    fill_rect(c, d, l, t, r, bo);
    ret0(c, 1);
}
void shim_USER32_ClipCursor(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_USER32_GetClipCursor(X64Ctx* c) { fill_rect(c, arg0(c), 0, 0, win().w, win().h); ret0(c, 1); }
void shim_USER32_SetCapture(X64Ctx* c) { (void)c; ret0(c, kFakeHwnd); }
void shim_USER32_ReleaseCapture(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_USER32_SetCursorPos(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_USER32_LockWorkStation(X64Ctx* c) { (void)c; ret0(c, 1); }

// ---- 显示 / 系统参数 ----
void shim_USER32_ChangeDisplaySettingsExW(X64Ctx* c) { (void)c; ret0(c, 0); }  // DISP_CHANGE_SUCCESSFUL
// ---- 显示枚举：必须报告「有一个 1920x1080 的主显示器」 ----
// 以前 EnumDisplayMonitors / EnumDisplayDevicesW 都直接 ret0，等于「这台机器没有任何显示器」。
// SDL3 的 WIN_InitModes 虽然恒返回 true（WIN_AddDisplays 找不到显示器也不报错），
// 但后续 SDL_GetPrimaryDisplay/SDL_GetDisplayBounds 会一路 "Invalid display index"，
// 引擎摆放窗口时就会失败——这条线不能再留空。
// 结构偏移按 mingw-w64 wingdi.h：
//   DEVMODEW: dmSize@68(220) dmFields@72 dmBitsPerPel@168 dmPelsWidth@172
//             dmPelsHeight@176 dmDisplayFrequency@184，sizeof=220
//   DISPLAY_DEVICEW: cb@0 DeviceName[32]@4 DeviceString[128]@68 StateFlags@324，sizeof=840
namespace {
constexpr uint64_t kFakeMonitor = 0x30001;
// 逐字符写 UTF-16LE（只处理 ASCII，够表示设备名）
void put_wascii(X64Ctx* c, uint64_t dst, const char* s, size_t units) {
    size_t i = 0;
    for (; s[i] && i + 1 < units; ++i)
        mem_write<uint16_t>(c, dst + i * 2, (uint16_t)(unsigned char)s[i]);
    if (i < units) mem_write<uint16_t>(c, dst + i * 2, 0);
}
}  // namespace

void shim_USER32_EnumDisplayDevicesW(X64Ctx* c) {
    const uint32_t idx = (uint32_t)arg1(c);
    const uint64_t out = arg2(c);
    if (idx != 0 || !out || !guest_mapped(out, 840)) { ret0(c, 0); return; }
    std::memset(guest_ptr_from_ctx(c, out), 0, 840);
    mem_write<uint32_t>(c, out + 0, 840);
    put_wascii(c, out + 4, "\\\\.\\DISPLAY1", 32);
    put_wascii(c, out + 68, "Fake Display", 128);
    mem_write<uint32_t>(c, out + 324, 0x1 | 0x4);   // ATTACHED_TO_DESKTOP | PRIMARY_DEVICE
    put_wascii(c, out + 328, "MONITOR\\FAKE1", 128);
    put_wascii(c, out + 584, "\\Registry\\Machine\\System\\Fake", 128);
    ret0(c, 1);
}

// BOOL EnumDisplayMonitors(HDC, LPCRECT, MONITORENUMPROC, LPARAM)
// 合成一次回调：回调是 guest 函数，调用方式与 runner 里 TLS 回调一致——
// 先在栈上压一个 0 作返回哨兵（lift 出来的 ret 就是 rsp+=8; return），再 dispatch。
void shim_USER32_EnumDisplayMonitors(X64Ctx* c) { mew_api_hit("EnumDisplayMonitors");
    const uint64_t cb = arg2(c);
    const uint64_t data = arg3(c);
    if (!cb) { ret0(c, 0); return; }
    static uint64_t rect_va = 0;
    if (!rect_va) rect_va = guest_alloc(c, 16);
    if (!rect_va) { ret0(c, 0); return; }
    fill_rect(c, rect_va, 0, 0, win().w, win().h);
    const uint64_t saved_rsp = c->rsp;
    c->rsp -= 8;
    mem_write<uint64_t>(c, c->rsp, 0);   // 返回哨兵：回到宿主
    c->rcx = kFakeMonitor;
    c->rdx = kFakeHdc;
    c->r8 = rect_va;
    c->r9 = data;
    dispatch_indirect(cb, c);
    c->rsp = saved_rsp;
    ret0(c, 1);
}

// BOOL EnumDisplaySettingsW(LPCWSTR, DWORD, DEVMODEW*)
void shim_USER32_EnumDisplaySettingsW(X64Ctx* c) {
    const uint32_t mode = (uint32_t)arg1(c);
    const uint64_t dm = arg2(c);
    if (!dm || !guest_mapped(dm, 220)) { ret0(c, 0); return; }
    // ENUM_CURRENT_SETTINGS = 0xFFFFFFFF，ENUM_REGISTRY_SETTINGS = 0xFFFFFFFE；
    // 只报一个模式，其余索引一律失败（SDL 靠这个判断枚举结束）。
    if (mode != 0xFFFFFFFFu && mode != 0xFFFFFFFEu) { ret0(c, 0); return; }
    std::memset(guest_ptr_from_ctx(c, dm), 0, 220);
    mem_write<uint16_t>(c, dm + 68, 220);                                   // dmSize
    mem_write<uint32_t>(c, dm + 72, 0x005C0000u);                           // BITS_PER_PEL|PELS_WIDTH|PELS_HEIGHT|DISPLAY_FREQUENCY
    mem_write<uint32_t>(c, dm + 168, 32);                                   // dmBitsPerPel
    mem_write<uint32_t>(c, dm + 172, (uint32_t)win().w);                     // dmPelsWidth
    mem_write<uint32_t>(c, dm + 176, (uint32_t)win().h);                     // dmPelsHeight
    mem_write<uint32_t>(c, dm + 184, 60);                                   // dmDisplayFrequency
    ret0(c, 1);
}
void shim_USER32_EnumDisplaySettingsExW(X64Ctx* c) { shim_USER32_EnumDisplaySettingsW(c); }
void shim_USER32_MonitorFromWindow(X64Ctx* c) { (void)c; ret0(c, kFakeHwnd); }
void shim_USER32_GetMonitorInfoW(X64Ctx* c) {
    const uint64_t p = arg1(c);
    if (p) {
        std::memset(guest_ptr_from_ctx(c, p), 0, 40);
        mem_write<uint32_t>(c, p + 0, 40);
        fill_rect(c, p + 4, 0, 0, win().w, win().h);
        fill_rect(c, p + 20, 0, 0, win().w, win().h);
        mem_write<uint32_t>(c, p + 36, 1);   // MONITORINFOF_PRIMARY
    }
    ret0(c, 1);
}
void shim_USER32_SystemParametersInfoW(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_SystemParametersInfoA(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_AdjustWindowRectEx(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_USER32_SetWindowRgn(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_USER32_SetLayeredWindowAttributes(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_USER32_FlashWindowEx(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_USER32_SetParent(X64Ctx* c) { ret0(c, kFakeHwnd); }
void shim_USER32_GetWindowPlacement(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_GetKeyboardLayout(X64Ctx* c) { (void)c; ret0(c, 0x0409); }
void shim_USER32_ToUnicode(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_LoadCursorW(X64Ctx* c) { (void)c; ret0(c, 0x30001); }
void shim_USER32_SetCursor(X64Ctx* c) { (void)c; ret0(c, 0x30001); }
void shim_USER32_SetWindowsHookExW(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_UnhookWindowsHookEx(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_USER32_DrawTextW(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_GetDlgItem(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_EndDialog(X64Ctx* c) { (void)c; ret0(c, 1); }
void shim_USER32_CreateIconFromResource(X64Ctx* c) { (void)c; ret0(c, 0); }

// ---- 剪贴板：一律「没有数据」 ----
void shim_USER32_OpenClipboard(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_CloseClipboard(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_EmptyClipboard(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_GetClipboardData(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_SetClipboardData(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_EnumClipboardFormats(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_IsClipboardFormatAvailable(X64Ctx* c) { (void)c; ret0(c, 0); }
void shim_USER32_GetClipboardSequenceNumber(X64Ctx* c) { (void)c; ret0(c, 0); }

// ---------------- 动态表剩余高频：绘制 / 输入 / 图标 / 注册表 / COM ----------------
// 这 30 个在引擎动态表里出现、我们此前**完全没有实现**（走 UNIMPL 弱占位，
// 一律 ret0 = 0）。对 Reg* 这类「0 = ERROR_SUCCESS」的 API 而言，返回 0 且不回填
// 出参比直接失败更糟（调用方会拿着未初始化的 hKey/value 继续跑），所以这里给真语义。
void shim_USER32_BeginPaint(X64Ctx* c) { g_v103_beginpaint.fetch_add(1, std::memory_order_relaxed); mew_api_hit("BeginPaint");   // HDC BeginPaint(HWND, LPPAINTSTRUCT)
    const uint64_t ps = arg1(c);
    // PAINTSTRUCT(x64)：hdc@0(8) fErase@8(4) rcPaint@12(16) fRestore@28(4)
    //                    fIncUpdate@32(4) rgbReserved@36(32)  -> sizeof 68，按 8 对齐 72
    // 早先这里把 fErase 写到了 +32（那是 fIncUpdate），代码复查时纠正。
    if (ps && guest_mapped(ps, 72)) {
        std::memset(guest_ptr_from_ctx(c, ps), 0, 72);
        mem_write<uint64_t>(c, ps + 0, kFakeHdc);        // hdc
        mem_write<uint32_t>(c, ps + 8, 1);               // fErase = TRUE
    }
    ret0(c, kFakeHdc);
}
void shim_USER32_EndPaint(X64Ctx* c) { g_v103_endpaint.fetch_add(1, std::memory_order_relaxed); mew_api_hit("EndPaint"); ret0(c, 1); }
void shim_USER32_GetUpdateRect(X64Ctx* c) {              // BOOL(HWND, LPRECT, BOOL)
    if (arg1(c)) fill_rect(c, arg1(c), 0, 0, 0, 0);
    ret0(c, 0);
}
void shim_USER32_InvalidateRect(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_ValidateRect(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_FillRect(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_GetFocus(X64Ctx* c) { ret0(c, kFakeHwnd); }
void shim_USER32_SetFocus(X64Ctx* c) { ret0(c, kFakeHwnd); }
void shim_USER32_GetCursorPos(X64Ctx* c) {
    const uint64_t p = arg0(c);
    if (p && guest_mapped(p, 8)) { mem_write<int32_t>(c, p, 0); mem_write<int32_t>(c, p + 4, 0); }
    ret0(c, 1);
}
void shim_USER32_SetTimer(X64Ctx* c) {
    static int logged = 0;
    if (logged++ < 12)
        std::fprintf(stderr, "[settimer] hwnd=0x%llx id=0x%llx elapse=%u cb=0x%llx caller=0x%llx\n",
                     (unsigned long long)arg0(c), (unsigned long long)arg1(c),
                     (unsigned)arg2(c), (unsigned long long)arg3(c),
                     (unsigned long long)cur_fn_va());
    ret0(c, 1);
}
void shim_USER32_KillTimer(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_GetQueueStatus(X64Ctx* c) { ret0(c, 0); }
void shim_USER32_RegisterRawInputDevices(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_GetRawInputData(X64Ctx* c) { ret0(c, 0); }
void shim_USER32_GetRawInputBuffer(X64Ctx* c) { ret0(c, 0); }
void shim_USER32_LoadIconW(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_CreateIconIndirect(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_DestroyIcon(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_DestroyCursor(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_TrackMouseEvent(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_GetClassInfoExW(X64Ctx* c) { ret0(c, 0); }   // 0 = 类未注册（SDL 会去注册）
void shim_USER32_UnregisterClassW(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_UnregisterClassA(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_RegisterClassExA(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_GetPropW(X64Ctx* c) { ret0(c, 0); }
void shim_USER32_SetPropW(X64Ctx* c) { ret0(c, 1); }
void shim_USER32_RemovePropW(X64Ctx* c) { ret0(c, 1); }
// MapVirtualKeyW(uCode, uMapType)：run 46061908947 里被调了 836 次且完全未实现
// （弱占位一律返回 0）。SDL/引擎在枚举键盘布局时会反复问，全 0 会让它一直扫。
// 这里按 Win32 语义给最小可用映射：
//   0=MAPVK_VK_TO_VSC  1=MAPVK_VSC_TO_VK  2=MAPVK_VK_TO_CHAR
//   3=MAPVK_VSC_TO_VK_EX  4=MAPVK_VK_TO_VSC_EX
void shim_USER32_MapVirtualKeyW(X64Ctx* c) { mew_api_hit("MapVirtualKeyW");
    const uint32_t code = (uint32_t)arg0(c);
    const uint32_t type = (uint32_t)arg1(c);
    uint32_t out = 0;
    switch (type) {
        case 0:   // VK -> VSC
        case 4:   // VK -> VSC_EX
            if (code >= 'A' && code <= 'Z') out = 0x1E + (code - 'A');
            else if (code >= '0' && code <= '9') out = 0x02 + (code - '0');
            else if (code == 0x20) out = 0x39;   // space
            else if (code >= 0x70 && code <= 0x87) out = 0x3B + (code - 0x70);  // F1..F24
            break;
        case 1:   // VSC -> VK
        case 3:   // VSC -> VK_EX
            if (code >= 0x1E && code <= 0x26) out = 'A' + (code - 0x1E);
            else if (code >= 0x02 && code <= 0x0B) out = '0' + (code - 0x02);
            else if (code == 0x39) out = 0x20;
            break;
        case 2:   // VK -> CHAR
            if (code >= 0x30 && code <= 0x5A) out = code;   // 数字与大写字母按 ASCII 回
            else if (code == 0x20) out = ' ';
            break;
        default:
            break;
    }
    ret0(c, out);
}
void shim_USER32_MapVirtualKeyA(X64Ctx* c) { shim_USER32_MapVirtualKeyW(c); }
void shim_USER32_GetDoubleClickTime(X64Ctx* c) { ret0(c, 500); }
void shim_USER32_MonitorFromPoint(X64Ctx* c) { ret0(c, 0x30001); }
void shim_USER32_SetRectEmpty(X64Ctx* c) {
    const uint64_t p = arg0(c);
    if (p) fill_rect(c, p, 0, 0, 0, 0);
    ret0(c, 1);
}
// 注册表：0 是 ERROR_SUCCESS，所以必须回真错误码，别让调用方拿着未初始化的 hKey 继续跑
void shim_ADVAPI32_RegOpenKeyExW(X64Ctx* c) {
    if (arg4(c)) mem_write<uint64_t>(c, arg4(c), 0);
    ret0(c, 2);   // ERROR_FILE_NOT_FOUND
}
void shim_ADVAPI32_RegQueryValueExW(X64Ctx* c) { ret0(c, 2); }
void shim_ADVAPI32_RegCloseKey(X64Ctx* c) { ret0(c, 0); }
// COM：S_OK；单线程模拟下不需要真初始化
void shim_OLE32_CoInitializeEx(X64Ctx* c) { ret0(c, 0); }
void shim_OLE32_OleInitialize(X64Ctx* c) { ret0(c, 0); }
void shim_OLE32_CoUninitialize(X64Ctx* c) { ret0(c, 0); }
void shim_OLE32_OleUninitialize(X64Ctx* c) { ret0(c, 0); }

// ---------------- GDI32 像素格式 + OPENGL32 / wgl：假 GL 3.3 上下文 ----------------
// 依据（run 46055985114 之后）：
//   * 引擎的动态表里有 ChoosePixelFormat/SetPixelFormat/DescribePixelFormat/
//     GetPixelFormat/SwapBuffers 这 5 个名字，我们**一个都没实现**；
//   * 同一张表里还有 27 个 gl*/wgl* 名字（glGetString/glGetIntegerv/glGenTextures/
//     glTexImage2D/glViewport/wglGetProcAddress/wglGetCurrentDC…），也全没实现；
//   * ApplicationBase::initGraphics 里写着 "This game requires OpenGL 3.2 or higher"，
//     所以窗口建起来之后 GL 就是下一关。
// 这一批按「最小可信」实现：上下文/像素格式一律成功，glGetString 报 3.3，
// glGenTextures 给真句柄，其余绘制类一律 no-op（不崩、不阻塞，够跑初始化）。
namespace {
constexpr uint64_t kFakeHglrc = 0x30001;
constexpr int32_t  kFakePixelFormat = 1;
uint32_t g_gl_tex_id = 0;

const char* gl_string_for(uint32_t name) {
    switch (name) {
        case 0x1F00: return "MewRecomp";                 // GL_VENDOR
        case 0x1F01: return "MewRecomp FakeGL";          // GL_RENDERER
        case 0x1F02: return "3.3.0 MewRecomp";           // GL_VERSION
        case 0x1F03: return "";                          // GL_EXTENSIONS
        case 0x8B8C: return "3.30";                      // GL_SHADING_LANGUAGE_VERSION
        default: return "";
    }
}

// 把 ASCII 写进一块新分配的 guest 内存并返回其地址（glGetString 用，调用次数很少）
uint64_t gl_new_cstr(X64Ctx* c, const char* s) {
    const size_t n = std::strlen(s) + 1;
    const uint64_t va = guest_alloc(c, n);
    if (!va) return 0;
    for (size_t i = 0; i < n; ++i) mem_write<uint8_t>(c, va + (uint64_t)i, (uint8_t)s[i]);
    return va;
}
}  // namespace

// ChoosePixelFormat 请求过的 PFD 原样留一份：SDL 的 legacy 路径是「先 Choose 再
// Describe 复核」。我们以前 Describe 恒报 color=32/depth=24/stencil=8，而 run
// 46117414301 实测它要的是 color=24/depth=16/stencil=0（第二次探测 depth=0），
// 复核判不匹配 → 报 "No matching GL pixel format available"（每轮 2 次）。
std::mutex g_pfd_mu;
uint8_t g_last_pfd[40] = {0};
bool g_has_last_pfd = false;

void note_requested_pfd(X64Ctx* c, uint64_t pfd) {
    if (!pfd || !guest_mapped(pfd, 40)) return;
    std::lock_guard<std::mutex> lk(g_pfd_mu);
    std::memcpy(g_last_pfd, guest_ptr_from_ctx(c, pfd), 40);
    g_has_last_pfd = true;
}

void shim_GDI32_ChoosePixelFormat(X64Ctx* c) {
    mew_api_hit("ChoosePixelFormat");
    static int logged = 0;
    const uint64_t pfd = arg1(c);
    if (logged++ < 12) {
        std::fprintf(stderr,
                     "[shim] ChoosePixelFormat(hdc=0x%llx pfd=0x%llx) -> %d  "
                     "req{nSize=%u nVersion=%u flags=0x%x type=%u color=%u depth=%u stencil=%u}",
                     (unsigned long long)arg0(c), (unsigned long long)pfd, kFakePixelFormat,
                     pfd ? (unsigned)(uint16_t)mem_read<uint16_t>(c, pfd + 0) : 0u,
                     pfd ? (unsigned)(uint16_t)mem_read<uint16_t>(c, pfd + 2) : 0u,
                     pfd ? (unsigned)mem_read<uint32_t>(c, pfd + 4) : 0u,
                     pfd ? (unsigned)mem_read<uint8_t>(c, pfd + 8) : 0u,
                     pfd ? (unsigned)mem_read<uint8_t>(c, pfd + 9) : 0u,
                     pfd ? (unsigned)mem_read<uint8_t>(c, pfd + 23) : 0u,
                     pfd ? (unsigned)mem_read<uint8_t>(c, pfd + 24) : 0u);
        std::fprintf(stderr, "\n");
    }
    note_requested_pfd(c, pfd);
    ret0(c, (uint64_t)kFakePixelFormat);
}
void shim_GDI32_SetPixelFormat(X64Ctx* c) { mew_api_hit("SetPixelFormat"); ret0(c, 1); }
void shim_GDI32_GetPixelFormat(X64Ctx* c) { ret0(c, (uint64_t)kFakePixelFormat); }
// BOOL DescribePixelFormat(HDC, int, UINT nBytes, LPPIXELFORMATDESCRIPTOR)
void shim_GDI32_DescribePixelFormat(X64Ctx* c) {
    const uint64_t p = arg3(c);
    mew_api_hit("DescribePixelFormat");
    static int logged = 0;
    if (logged++ < 12)
        std::fprintf(stderr, "[shim] DescribePixelFormat(hdc=0x%llx fmt=%d bytes=%u) buf=0x%llx\n",
                     (unsigned long long)arg0(c), (int)(uint32_t)arg1(c),
                     (unsigned)(uint32_t)arg2(c), (unsigned long long)p);
    if (p && guest_mapped(p, 40)) {
        uint8_t tmp[40] = {0};
        bool have = false;
        {
            std::lock_guard<std::mutex> lk(g_pfd_mu);
            have = g_has_last_pfd;
            if (have) std::memcpy(tmp, g_last_pfd, 40);
        }
        if (!have) {
            // 没 Choose 过：给一份保守的默认（老行为）
            tmp[0] = 40; tmp[2] = 1;
            tmp[4] = 0x25;
            tmp[8] = 0;
            tmp[9] = 32;
            tmp[23] = 24;
            tmp[24] = 8;
        } else {
            // 镜像请求：nSize/nVersion 按 Windows 语义硬填，dwFlags 保证含 GL 三位
            tmp[0] = 40; tmp[2] = 1;
            tmp[4] = (uint8_t)(tmp[4] | 0x25);
        }
        std::memcpy(guest_ptr_from_ctx(c, p), tmp, 40);
    }
    ret0(c, 1);
}
void shim_GDI32_SwapBuffers(X64Ctx* c) { ret0(c, 1); }


// ---------------- v98c：一次性 GL 上下文探测（只读，不改行为） ----------------
// 要回答的问题：我们现在交给引擎的「上下文」是真 GL context，还是我们垫出来的假句柄？
// 判据：wglMakeCurrent 时宿主 glXGetCurrentContext()/eglGetCurrentContext() 的返回值，
// 以及宿主 glGetString(GL_RENDERER/GL_VERSION)。两者非空 = 有真上下文，那 742,229 次
// 全屏 blit 是打给一个真的空 surface；两者为空 = 整条 GL 都是我们的空壳，必须先上
// OSMesa / EGL surfaceless 离屏上下文，否则 draw 接得再全也画不出东西。
typedef const unsigned char* (*PFN_host_glGetString)(unsigned int);
typedef void* (*PFN_host_glXGetCurrentContext)(void);
typedef void* (*PFN_host_eglGetCurrentContext)(void);
void gl_context_probe_once() {
    static std::mutex mu;
    static bool done = false;
    std::lock_guard<std::mutex> lk(mu);
    if (done) return;
    done = true;
    void* hgl  = dlopen("libGL.so.1", RTLD_LAZY);
    void* hglx = hgl ? hgl : dlopen("libGLX.so.0", RTLD_LAZY);
    void* hegl = dlopen("libEGL.so.1", RTLD_LAZY);
    auto pglX = (PFN_host_glXGetCurrentContext)(hglx ? dlsym(hglx, "glXGetCurrentContext") : nullptr);
    auto pegl = (PFN_host_eglGetCurrentContext)(hegl ? dlsym(hegl, "eglGetCurrentContext") : nullptr);
    auto pstr = (PFN_host_glGetString)(hgl ? dlsym(hgl, "glGetString") : nullptr);
    void* cx = pglX ? pglX() : nullptr;
    void* ec = pegl ? pegl() : nullptr;
    const char* ver = pstr ? (const char*)pstr(0x1F02u) : nullptr;
    const char* ren = pstr ? (const char*)pstr(0x1F01u) : nullptr;
    std::fprintf(stderr, "[glctx] glX_ctx=%p egl_ctx=%p host_GL_VERSION=\"%s\" host_GL_RENDERER=\"%s\"\n",
                 cx, ec, ver ? ver : "(null)", ren ? ren : "(null)");
}

void shim_OPENGL32_wglCreateContext(X64Ctx* c) { mew_api_hit("wglCreateContext"); gl_context_probe_once(); ret0(c, kFakeHglrc); }
void shim_OPENGL32_wglCreateContextAttribsARB(X64Ctx* c) { mew_api_hit("wglCreateContextAttribsARB"); ret0(c, kFakeHglrc); }

// v99（备而未推）：如果 [glctx] 显示宿主没有真上下文，下一个问题就是「能不能自己造一个」。
// 这段只做只读查询：dlopen libEGL，用 eglGetPlatformDisplay(EGL_PLATFORM_SURFACELESS_MESA)
// + eglInitialize + eglQueryString 问出 EGL 厂商/版本；不创建 context、不绑定 API、不改行为。
typedef void* (*PFN_host_eglGetPlatformDisplay)(unsigned int, void*, const long*);
typedef unsigned int (*PFN_host_eglInitialize)(void*, int*, int*);
typedef const char* (*PFN_host_eglQueryString)(void*, int);
void gl_egl_probe_once() {
    static std::mutex mu;
    static bool done = false;
    std::lock_guard<std::mutex> lk(mu);
    if (done) return;
    done = true;
    void* hegl = dlopen("libEGL.so.1", RTLD_LAZY);
    void* hos  = dlopen("libOSMesa.so.8", RTLD_LAZY);
    std::fprintf(stderr, "[glctx] dlopen libEGL.so.1=%s libOSMesa.so.8=%s\n",
                 hegl ? "ok" : "absent", hos ? "ok" : "absent");
    if (!hegl) return;
    auto pGetDpy = (PFN_host_eglGetPlatformDisplay)dlsym(hegl, "eglGetPlatformDisplay");
    auto pInit   = (PFN_host_eglInitialize)dlsym(hegl, "eglInitialize");
    auto pQuery  = (PFN_host_eglQueryString)dlsym(hegl, "eglQueryString");
    void* dpy = nullptr;
    if (pGetDpy) dpy = pGetDpy(0x31DDu /*EGL_PLATFORM_SURFACELESS_MESA*/, nullptr, nullptr);
    if (!dpy) { std::fprintf(stderr, "[glctx] surfaceless display = null\n"); return; }
    int maj = 0, min = 0;
    unsigned int ok = pInit ? pInit(dpy, &maj, &min) : 0u;
    const char* ven = pQuery ? pQuery(dpy, 0x3053) : nullptr;
    const char* ver = pQuery ? pQuery(dpy, 0x3054) : nullptr;
    std::fprintf(stderr, "[glctx] EGL surfaceless init=%u version=%d.%d vendor=\"%s\" eglver=\"%s\"\n",
                 ok, maj, min, ven ? ven : "(null)", ver ? ver : "(null)");
}

void shim_OPENGL32_wglMakeCurrent(X64Ctx* c) { mew_api_hit("wglMakeCurrent"); gl_context_probe_once(); gl_egl_probe_once(); ret0(c, 1); }
void shim_OPENGL32_wglDeleteContext(X64Ctx* c) { mew_api_hit("wglDeleteContext"); ret0(c, 1); }
void shim_OPENGL32_wglGetCurrentContext(X64Ctx* c) { mew_api_hit("wglGetCurrentContext"); ret0(c, kFakeHglrc); }
void shim_OPENGL32_wglGetCurrentDC(X64Ctx* c) { mew_api_hit("wglGetCurrentDC"); ret0(c, kFakeHdc); }
void shim_OPENGL32_wglSwapBuffers(X64Ctx* c) { mew_api_hit("wglSwapBuffers"); ret0(c, 1); }
void shim_OPENGL32_wglSwapIntervalEXT(X64Ctx* c) { mew_api_hit("wglSwapIntervalEXT"); ret0(c, 1); }
void shim_OPENGL32_wglGetProcAddress(X64Ctx* c) { mew_api_hit("wglGetProcAddress");
    const char* name = (const char*)guest_ptr_from_ctx(c, arg0(c));
    uint64_t r = (name && name[0]) ? shim_KERNEL32_LookupSynthetic(name) : 0;
    // 实验开关：MEW_FAKE_GL=1 时，未登记的名字一律落到通用 no-op，保证引擎拿不到
    // NULL 函数指针（否则一旦它真去 call，崩法极难定位）。关闭时这一行不生效。
    if (!r && name && name[0]) {
        bool show = false;
        {
            std::lock_guard<std::mutex> lk(glmiss_mu());
            std::vector<std::string>& miss = glmiss_names();
            bool dup = false;
            for (size_t i = 0; i < miss.size(); ++i)
                if (miss[i] == name) { dup = true; break; }
            if (!dup) { miss.push_back(name); show = (miss.size() <= 400); }
        }
        if (show)
            std::fprintf(stderr, "[glmiss] wglGetProcAddress(\"%s\") -> 0 caller=0x%llx\n",
                         name, (unsigned long long)cur_fn_va());
    }
    if (!r && name && name[0] && fake_gl_on())
        r = shim_KERNEL32_LookupSynthetic("gl_generic_noop");
    // 纯观测，不改行为（返回值与解析路径一个字节都没动）：
    // run 46118344430 实测 wglGetProcAddress 被调了 2861 次，而我们登记的 GL 入口只有 25 个
    // —— 绝大多数名字拿到的都是 0。引擎的 GL 加载器一旦真去 call 其中某个空指针，崩法会
    // 非常难看且极难定位（和现在这个 0x1c 读一样）。这里只把「解析失败」的名字去重打出来，
    // 成功的打会光 2861 行淹没日志。下一轮就能拿到完整缺失清单，一次性补进表里。
    ret0(c, r);
}
// BOOL wglChoosePixelFormatARB(HDC, const int*, const FLOAT*, UINT, int*, UINT*)
void shim_OPENGL32_wglChoosePixelFormatARB(X64Ctx* c) {
    mew_api_hit("wglChoosePixelFormatARB");
    const uint64_t formats = arg4(c);
    const uint64_t nout = arg5(c);
    static int logged = 0;
    if (logged++ < 12)
        std::fprintf(stderr, "[shim] wglChoosePixelFormatARB(hdc=0x%llx attribs=0x%llx n=%u out=0x%llx nout=0x%llx)\n",
                     (unsigned long long)arg0(c), (unsigned long long)arg1(c),
                     (unsigned)(uint32_t)arg2(c), (unsigned long long)formats,
                     (unsigned long long)nout);
    if (formats && guest_mapped(formats, 4)) mem_write<int32_t>(c, formats, kFakePixelFormat);
    if (nout) mem_write<uint32_t>(c, nout, 1);
    ret0(c, 1);
}

// BOOL wglGetPixelFormatAttribivARB(HDC, int iPixelFormat, int iLayerPlane,
//                                  UINT nAttributes, const int* piAttribs, int* piValues)
// 为什么必须实现：SDL 的 WIN_GL_SetupWindow 拿到 wglChoosePixelFormatARB 之后，
// 会再用本函数逐项核对属性；这个函数缺失时 wglGetProcAddress 返回 0，SDL 判
//   "No matching GL pixel format available"
// 并放弃建 GL 上下文（run 46105611557 实测这条 2 次，正好对应两轮建窗）。
void shim_OPENGL32_wglGetPixelFormatAttribivARB(X64Ctx* c) {
    const uint32_t n = (uint32_t)arg3(c);
    const uint64_t pattr = arg4(c);
    const uint64_t pval = arg5(c);
    if (!pattr || !pval || n == 0 || n > 64) { ret0(c, 0); return; }
    for (uint32_t i = 0; i < n; ++i) {
        const int32_t a = mem_read<int32_t>(c, pattr + (uint64_t)i * 4);
        int32_t v = 0;
        switch (a) {
            case 0x2001: v = 1; break;       // WGL_DRAW_TO_WINDOW_ARB
            case 0x2003: v = 0x2027; break;  // WGL_ACCELERATION_ARB = FULL
            case 0x200B: v = 1; break;       // WGL_SUPPORT_OPENGL_ARB
            case 0x2011: v = 1; break;       // WGL_DOUBLE_BUFFER_ARB
            case 0x2013: v = 0x202B; break;  // WGL_PIXEL_TYPE_ARB = RGBA
            case 0x2014: v = 32; break;      // WGL_COLOR_BITS_ARB
            case 0x2015: v = 8; break;       // WGL_RED_BITS_ARB
            case 0x2017: v = 8; break;       // WGL_GREEN_BITS_ARB
            case 0x2019: v = 8; break;       // WGL_BLUE_BITS_ARB
            case 0x201B: v = 8; break;       // WGL_ALPHA_BITS_ARB
            case 0x2022: v = 24; break;      // WGL_DEPTH_BITS_ARB
            case 0x2023: v = 8; break;       // WGL_STENCIL_BITS_ARB
            default:     v = 0; break;       // STEREO / SAMPLES / SAMPLE_BUFFERS = 0
        }
        mem_write<int32_t>(c, pval + (uint64_t)i * 4, v);
    }
    ret0(c, 1);
}

// BOOL wglGetPixelFormatAttribfvARB(HDC, int, int, UINT, const int*, FLOAT*)
void shim_OPENGL32_wglGetPixelFormatAttribfvARB(X64Ctx* c) {
    const uint32_t n = (uint32_t)arg3(c);
    const uint64_t pval = arg5(c);
    if (!pval || n == 0 || n > 64) { ret0(c, 0); return; }
    for (uint32_t i = 0; i < n; ++i) mem_write<float>(c, pval + (uint64_t)i * 4, 1.0f);
    ret0(c, 1);
}

void shim_OPENGL32_glGetString(X64Ctx* c) { mew_api_hit("glGetString");
    // 每个 pname 只分配一次：早先每次调用都 guest_alloc，长跑下来会持续泄漏 guest 堆。
    static uint64_t cache[6] = {0, 0, 0, 0, 0, 0};
    const uint32_t nm = (uint32_t)arg0(c);
    int ix = 5;
    switch (nm) {
        case 0x1F00: ix = 0; break;   // GL_VENDOR
        case 0x1F01: ix = 1; break;   // GL_RENDERER
        case 0x1F02: ix = 2; break;   // GL_VERSION
        case 0x1F03: ix = 3; break;   // GL_EXTENSIONS
        case 0x8B8C: ix = 4; break;   // GL_SHADING_LANGUAGE_VERSION
        default: ix = 5; break;
    }
    if (!cache[ix]) cache[ix] = gl_new_cstr(c, gl_string_for(nm));
    // 把 pname 和返回内容打出来：initGraphics 里的 "This game requires OpenGL 3.2
    // or higher" 就在这里判，GL_EXTENSIONS 现在返回空串，引擎只要 strstr 查扩展
    // 就会失败——到底是查版本还是查扩展，看这几行就知道。
    static int logged = 0;
    if (logged++ < 24)
        std::fprintf(stderr, "[shim] glGetString(0x%04x) -> \"%s\" caller=0x%llx\n",
                     nm, gl_string_for(nm), (unsigned long long)cur_fn_va());
    ret0(c, cache[ix]);
}
void shim_OPENGL32_glGetIntegerv(X64Ctx* c) { mew_api_hit("glGetIntegerv");
    const uint32_t pname = (uint32_t)arg0(c);
    const uint64_t out = arg1(c);
    if (!out) { ret0(c, 0); return; }
    int32_t v = 0;
    switch (pname) {
        case 0x0D33: v = 16384; break;   // GL_MAX_TEXTURE_SIZE
        case 0x8872: v = 16; break;      // GL_MAX_TEXTURE_IMAGE_UNITS
        case 0x8B4D: v = 32; break;      // GL_MAX_COMBINED_TEXTURE_IMAGE_UNITS
        case 0x8869: v = 16; break;      // GL_MAX_VERTEX_ATTRIBS
        case 0x8DFB: v = 1024; break;    // GL_MAX_VERTEX_UNIFORM_VECTORS
        case 0x8DFD: v = 1024; break;    // GL_MAX_FRAGMENT_UNIFORM_VECTORS
        case 0x8DFC: v = 32; break;      // GL_MAX_VARYING_VECTORS
        case 0x0BA2: {                   // GL_VIEWPORT -> 4 ints
            mem_write<int32_t>(c, out + 0, 0);
            mem_write<int32_t>(c, out + 4, 0);
            mem_write<int32_t>(c, out + 8, win().w);
            mem_write<int32_t>(c, out + 12, win().h);
            ret0(c, 0);
            return;
        }
        default: v = 0; break;
    }
    mem_write<int32_t>(c, out, v);
    ret0(c, 0);
}
void shim_OPENGL32_glGenTextures(X64Ctx* c) {
    const int32_t n = (int32_t)arg0(c);
    const uint64_t out = arg1(c);
    if (out) for (int32_t i = 0; i < n && i < 64; ++i)
        mem_write<uint32_t>(c, out + (uint64_t)i * 4, ++g_gl_tex_id);
    ret0(c, 0);
}

// 其余 GL 入口：绘制态一律 no-op（语义上是「设置成功」，不改任何宿主状态）
void shim_OPENGL32_glBindTexture(X64Ctx* c) { mew_api_hit("glBindTexture"); ret0(c, 0); }
void shim_OPENGL32_glBlendFunc(X64Ctx* c) { mew_api_hit("glBlendFunc"); ret0(c, 0); }
void shim_OPENGL32_glClear(X64Ctx* c) { mew_api_hit("glClear");
    static int logged = 0;
    if (logged++ < 12)
        std::fprintf(stderr, "[framefn] glClear caller=0x%llx\n", (unsigned long long)cur_fn_va());
    ret0(c, 0); }
void shim_OPENGL32_glClearColor(X64Ctx* c) { mew_api_hit("glClearColor");
    static int logged = 0;
    if (logged++ < 12)
        std::fprintf(stderr, "[framefn] glClearColor caller=0x%llx\n",
                     (unsigned long long)cur_fn_va());
    ret0(c, 0); }
void shim_OPENGL32_glColorMask(X64Ctx* c) { mew_api_hit("glColorMask"); ret0(c, 0); }
void shim_OPENGL32_glCopyTexSubImage2D(X64Ctx* c) { mew_api_hit("glCopyTexSubImage2D"); ret0(c, 0); }
void shim_OPENGL32_glDeleteTextures(X64Ctx* c) { mew_api_hit("glDeleteTextures"); ret0(c, 0); }
void shim_OPENGL32_glDepthMask(X64Ctx* c) { mew_api_hit("glDepthMask"); ret0(c, 0); }
void shim_OPENGL32_glDisable(X64Ctx* c) { mew_api_hit("glDisable"); ret0(c, 0); }
void shim_OPENGL32_glDrawArrays(X64Ctx* c) { mew_api_hit("glDrawArrays"); ret0(c, 0); }
void shim_OPENGL32_glEnable(X64Ctx* c) { mew_api_hit("glEnable"); ret0(c, 0); }
void shim_OPENGL32_glLineWidth(X64Ctx* c) { mew_api_hit("glLineWidth"); ret0(c, 0); }
void shim_OPENGL32_glPixelStorei(X64Ctx* c) { mew_api_hit("glPixelStorei"); ret0(c, 0); }
void shim_OPENGL32_glPointSize(X64Ctx* c) { mew_api_hit("glPointSize"); ret0(c, 0); }
void shim_OPENGL32_glPolygonMode(X64Ctx* c) { mew_api_hit("glPolygonMode"); ret0(c, 0); }
void shim_OPENGL32_glScissor(X64Ctx* c) { mew_api_hit("glScissor"); ret0(c, 0); }
void shim_OPENGL32_glStencilFunc(X64Ctx* c) { mew_api_hit("glStencilFunc"); ret0(c, 0); }
void shim_OPENGL32_glStencilMask(X64Ctx* c) { mew_api_hit("glStencilMask"); ret0(c, 0); }
void shim_OPENGL32_glStencilOp(X64Ctx* c) { mew_api_hit("glStencilOp"); ret0(c, 0); }
void shim_OPENGL32_glTexImage2D(X64Ctx* c) { mew_api_hit("glTexImage2D"); ret0(c, 0); }
void shim_OPENGL32_glTexParameteri(X64Ctx* c) { mew_api_hit("glTexParameteri"); ret0(c, 0); }
void shim_OPENGL32_glViewport(X64Ctx* c) { mew_api_hit("glViewport");
    static int logged = 0;
    if (logged++ < 12)
        std::fprintf(stderr, "[framefn] glViewport x=%d y=%d w=%d h=%d caller=0x%llx\n",
                     (int)arg0(c), (int)arg1(c), (int)arg2(c), (int)arg3(c),
                     (unsigned long long)cur_fn_va());
    ret0(c, 0); }

// ---- 动态表登记的 159 个符号：定义散落在本文件各处，这里统一前置声明 ----
void shim_GDI32_CreateCompatibleDC(X64Ctx*);
void shim_GDI32_CreateDCW(X64Ctx*);
void shim_GDI32_CreateDCA(X64Ctx*);
void shim_GDI32_CreateFontIndirectW(X64Ctx*);
void shim_GDI32_DeleteDC(X64Ctx*);
void shim_GDI32_DeleteObject(X64Ctx*);
void shim_GDI32_CreateBitmap(X64Ctx*);
void shim_GDI32_CreateCompatibleBitmap(X64Ctx*);
void shim_GDI32_GetDIBits(X64Ctx*);
void shim_KERNEL32_VerSetConditionMask(X64Ctx*);
void shim_KERNEL32_VerifyVersionInfoW(X64Ctx*);
void shim_GDI32_GetDeviceCaps(X64Ctx*);
void shim_GDI32_GetTextExtentPoint32A(X64Ctx*);
void shim_GDI32_GetTextMetricsW(X64Ctx*);
void shim_GDI32_SelectObject(X64Ctx*);
void shim_KERNEL32_AddVectoredExceptionHandler(X64Ctx*);
void shim_KERNEL32_AttachConsole(X64Ctx*);
void shim_KERNEL32_CloseThreadpoolWork(X64Ctx*);
void shim_KERNEL32_CompareStringA(X64Ctx*);
void shim_KERNEL32_CompareStringW(X64Ctx*);
void shim_KERNEL32_CreateDirectoryW(X64Ctx*);
void shim_KERNEL32_CreateMutexW(X64Ctx*);
void shim_KERNEL32_CreateSemaphoreW(X64Ctx*);
void shim_KERNEL32_CreateThreadpoolWork(X64Ctx*);
void shim_KERNEL32_DeleteFileW(X64Ctx*);
void shim_KERNEL32_DeviceIoControl(X64Ctx*);
void shim_KERNEL32_EnumSystemLocalesW(X64Ctx*);
void shim_KERNEL32_ExitThread(X64Ctx*);
void shim_KERNEL32_FindClose(X64Ctx*);
void shim_KERNEL32_FindFirstFileW(X64Ctx*);
void shim_KERNEL32_FindNextFileW(X64Ctx*);
void shim_KERNEL32_FormatMessageA(X64Ctx*);
void shim_KERNEL32_FormatMessageW(X64Ctx*);
void shim_KERNEL32_FreeLibrary(X64Ctx*);
void shim_KERNEL32_FreeLibraryWhenCallbackReturns(X64Ctx*);
void shim_KERNEL32_GetConsoleMode(X64Ctx*);
void shim_KERNEL32_GetConsoleOutputCP(X64Ctx*);
void shim_KERNEL32_GetCurrentDirectoryW(X64Ctx*);
void shim_KERNEL32_GetEnvironmentVariableA(X64Ctx*);
void shim_KERNEL32_GetExitCodeThread(X64Ctx*);
void shim_KERNEL32_GetLocaleInfoA(X64Ctx*);
void shim_KERNEL32_GetLocaleInfoW(X64Ctx*);
void shim_KERNEL32_GetLogicalDrives(X64Ctx*);
void shim_KERNEL32_GetModuleFileNameA(X64Ctx*);
void shim_KERNEL32_GetNativeSystemInfo(X64Ctx*);
void shim_KERNEL32_GetProcAddress(X64Ctx*);
void shim_KERNEL32_GetSystemTime(X64Ctx*);
void shim_KERNEL32_GetTimeZoneInformation(X64Ctx*);
void shim_KERNEL32_GetUserDefaultLCID(X64Ctx*);
void shim_KERNEL32_GlobalAlloc(X64Ctx*);
void shim_KERNEL32_GlobalFree(X64Ctx*);
void shim_KERNEL32_GlobalLock(X64Ctx*);
void shim_KERNEL32_GlobalMemoryStatusEx(X64Ctx*);
void shim_KERNEL32_GlobalSize(X64Ctx*);
void shim_KERNEL32_GlobalUnlock(X64Ctx*);
void shim_KERNEL32_InitOnceBeginInitialize(X64Ctx*);
void shim_KERNEL32_InitOnceComplete(X64Ctx*);
void shim_KERNEL32_IsWow64Process(X64Ctx*);
void shim_KERNEL32_LoadLibraryA(X64Ctx*);
void shim_KERNEL32_LoadLibraryExW(X64Ctx*);
void shim_KERNEL32_LoadLibraryW(X64Ctx*);
void shim_KERNEL32_MulDiv(X64Ctx*);
void shim_KERNEL32_ReadConsoleW(X64Ctx*);
void shim_KERNEL32_ReleaseSemaphore(X64Ctx*);
void shim_KERNEL32_RemoveVectoredExceptionHandler(X64Ctx*);
void shim_KERNEL32_RtlCaptureStackBackTrace(X64Ctx*);
void shim_KERNEL32_RtlUnwindEx(X64Ctx*);
void shim_KERNEL32_SetConsoleCtrlHandler(X64Ctx*);
void shim_KERNEL32_SetEnvironmentVariableA(X64Ctx*);
void shim_KERNEL32_SetEnvironmentVariableW(X64Ctx*);
void shim_KERNEL32_SetErrorMode(X64Ctx*);
void shim_KERNEL32_SetStdHandle(X64Ctx*);
void shim_KERNEL32_SetThreadExecutionState(X64Ctx*);
void shim_KERNEL32_SubmitThreadpoolWork(X64Ctx*);
void shim_KERNEL32_TerminateProcess(X64Ctx*);
void shim_KERNEL32_WaitForSingleObjectEx(X64Ctx*);
void shim_KERNEL32_WaitForThreadpoolWorkCallbacks(X64Ctx*);
void shim_KERNEL32_WriteConsoleW(X64Ctx*);
void shim_SHELL32_SHGetFolderPathW(X64Ctx*);
void shim_USER32_AdjustWindowRectEx(X64Ctx*);
void shim_USER32_CallWindowProcW(X64Ctx*);
void shim_USER32_ChangeDisplaySettingsExW(X64Ctx*);
void shim_USER32_ClientToScreen(X64Ctx*);
void shim_USER32_ClipCursor(X64Ctx*);
void shim_USER32_CloseClipboard(X64Ctx*);
void shim_USER32_CreateIconFromResource(X64Ctx*);
void shim_USER32_CreateWindowExA(X64Ctx*);
void shim_USER32_CreateWindowExW(X64Ctx*);
void shim_USER32_DefWindowProcW(X64Ctx*);
void shim_USER32_DestroyWindow(X64Ctx*);
void shim_USER32_DialogBoxIndirectParamW(X64Ctx*);
void shim_USER32_DispatchMessageW(X64Ctx*);
void shim_USER32_DrawTextW(X64Ctx*);
void shim_USER32_EmptyClipboard(X64Ctx*);
void shim_USER32_EnableWindow(X64Ctx*);
void shim_USER32_EndDialog(X64Ctx*);
void shim_USER32_EnumClipboardFormats(X64Ctx*);
void shim_USER32_EnumDisplayDevicesW(X64Ctx*);
void shim_USER32_EnumDisplayMonitors(X64Ctx*);
void shim_USER32_EnumDisplaySettingsW(X64Ctx*);
void shim_USER32_FlashWindowEx(X64Ctx*);
void shim_USER32_GetAsyncKeyState(X64Ctx*);
void shim_USER32_GetClientRect(X64Ctx*);
void shim_USER32_GetClipCursor(X64Ctx*);
void shim_USER32_GetClipboardData(X64Ctx*);
void shim_USER32_GetClipboardSequenceNumber(X64Ctx*);
void shim_USER32_GetDC(X64Ctx*);
void shim_USER32_GetDesktopWindow(X64Ctx*);
void shim_USER32_GetDlgItem(X64Ctx*);
void shim_USER32_GetForegroundWindow(X64Ctx*);
void shim_USER32_GetKeyState(X64Ctx*);
void shim_USER32_GetKeyboardLayout(X64Ctx*);
void shim_USER32_GetKeyboardState(X64Ctx*);
void shim_USER32_GetMessageExtraInfo(X64Ctx*);
void shim_USER32_GetMessagePos(X64Ctx*);
void shim_USER32_GetMessageTime(X64Ctx*);
void shim_USER32_GetMessageW(X64Ctx*);
void shim_USER32_GetMonitorInfoW(X64Ctx*);
void shim_USER32_GetRawInputDeviceInfoA(X64Ctx*);
void shim_USER32_GetRawInputDeviceList(X64Ctx*);
void shim_USER32_GetSystemMetrics(X64Ctx*);
void shim_USER32_GetWindowLongPtrW(X64Ctx*);
void shim_USER32_GetWindowLongW(X64Ctx*);
void shim_USER32_GetWindowPlacement(X64Ctx*);
void shim_USER32_GetWindowRect(X64Ctx*);
void shim_USER32_GetWindowTextLengthW(X64Ctx*);
void shim_USER32_GetWindowTextW(X64Ctx*);
void shim_USER32_GetWindowThreadProcessId(X64Ctx*);
void shim_USER32_IntersectRect(X64Ctx*);
void shim_USER32_IsClipboardFormatAvailable(X64Ctx*);
void shim_USER32_IsWindow(X64Ctx*);
void shim_USER32_LoadCursorW(X64Ctx*);
void shim_USER32_MonitorFromWindow(X64Ctx*);
void shim_USER32_OpenClipboard(X64Ctx*);
void shim_USER32_PeekMessageW(X64Ctx*);
void shim_USER32_PostMessageW(X64Ctx*);
void shim_USER32_PostThreadMessageW(X64Ctx*);
void shim_USER32_PtInRect(X64Ctx*);
void shim_USER32_RegisterClassExW(X64Ctx*);
void shim_USER32_RegisterClassW(X64Ctx*);
void shim_USER32_RegisterWindowMessageA(X64Ctx*);
void shim_USER32_ReleaseCapture(X64Ctx*);
void shim_USER32_ReleaseDC(X64Ctx*);
void shim_USER32_ScreenToClient(X64Ctx*);
void shim_USER32_SendMessageA(X64Ctx*);
void shim_USER32_SendMessageW(X64Ctx*);
void shim_USER32_SetActiveWindow(X64Ctx*);
void shim_USER32_SetCapture(X64Ctx*);
void shim_USER32_SetClipboardData(X64Ctx*);
void shim_USER32_SetCursor(X64Ctx*);
void shim_USER32_SetCursorPos(X64Ctx*);
void shim_USER32_SetForegroundWindow(X64Ctx*);
void shim_USER32_SetLayeredWindowAttributes(X64Ctx*);
void shim_USER32_SetParent(X64Ctx*);
void shim_USER32_SetWindowLongPtrW(X64Ctx*);
void shim_USER32_SetWindowLongW(X64Ctx*);
void shim_USER32_SetWindowPos(X64Ctx*);
void shim_USER32_SetWindowRgn(X64Ctx*);
void shim_USER32_SetWindowTextW(X64Ctx*);
void shim_USER32_SetWindowsHookExW(X64Ctx*);
void shim_USER32_ShowWindow(X64Ctx*);
void shim_USER32_SystemParametersInfoA(X64Ctx*);
void shim_USER32_SystemParametersInfoW(X64Ctx*);
void shim_USER32_ToUnicode(X64Ctx*);
void shim_USER32_TranslateMessage(X64Ctx*);
void shim_USER32_UnhookWindowsHookEx(X64Ctx*);

// ---------------- 动态加载：伪造模块句柄 + 合成函数地址 -> 真垫片 ----------------
bool fake_gl_on() {
    static int v = -1;
    if (v < 0) { const char* e = std::getenv("MEW_FAKE_GL"); v = (e && e[0] == '1') ? 1 : 0; }
    return v == 1;
}

// ---- 这 8 个的定义必须落在**全局作用域**（stage3 链接性缺口） ----
// shims_auto.cpp 为每个 API 生成一份 __attribute__((weak)) 的 UNIMPL 桩；
// 本文件里若定义位于匿名 namespace 内，就是 internal linkage **压不过 weak 全局符号**，
// 链接进去的仍是生成的那份桩，调用方看到的永远是「未实现」。
// run 46209419392 的 UNIMPL API 仍报 7 项（CoCreateInstance/GetMenu/...）就是这个原因，
// 不是没写实现。这里先给全局声明，再把定义搬到匿名 namespace 结束之后。
void shim_USER32_GetMenu(X64Ctx*);
void shim_USER32_RegisterClipboardFormatW(X64Ctx*);
void shim_USER32_RegisterDeviceNotificationW(X64Ctx*);
void shim_OLE32_RegisterDragDrop(X64Ctx*);
void shim_OLE32_RevokeDragDrop(X64Ctx*);
void shim_OLE32_CoTaskMemFree(X64Ctx*);
void shim_OLE32_CoCreateInstance(X64Ctx*);
void shim_GDI32_GetICMProfileW(X64Ctx*);

namespace {

struct DynApi { const char* name; RecompFn fn; };

uint64_t fake_module_handle() { return 0x7FFF00000000ULL; }


// 映射表：引擎/CRT 会 GetProcAddress 的常见入口

// ---------------- GL 对象模型桩（实验；默认关闭，MEW_FAKE_GL=1 才启用） ----------------
// 实测（run 46176912115）：k32 只登记 37 个 GL 入口，引擎用 wglGetProcAddress 探测的
// 400 个名字全部拿 0，其中整条着色器管线（glCreateShader / glCompileShader /
// glGetShaderiv / glLinkProgram / glUseProgram…）都是 NULL —— 那 8 条
// "Error while compiling *.shader" 就是这么来的，不是 shader 写错。
// 这里补一套「句柄唯一、状态机自洽、但不真的渲染」的对象模型，并给未登记的名字一个
// 通用 no-op，好让引擎的渲染线程能真正跑起来，看它是否解开那两个 cv 的空转。
// **默认关闭**：不开 MEW_FAKE_GL 时 wglGetProcAddress 的返回值与今天逐字节相同。
uint64_t gl_next_obj(uint64_t seed) { static uint64_t n = 0; return seed + (++n); }
void shim_OPENGL32_gl_generic_noop(X64Ctx* c) { ret0(c, 0); }

// ---------------- v97：draw 系列 8 个入口（小炸鱼定，先只接这 8 个） ----------------
// 为什么要接：v96 的 400 条 [glmiss] 里，draw 这一整层（glDrawRangeElements /
// glMultiDrawArrays / glMultiDrawElements / glDrawBuffers / glBlitFramebuffer /
// glDrawArraysInstanced / glDrawElementsInstanced / glDrawElementsBaseVertex）全是 0，
// 引擎的 GL 加载器会把「拿到 0」理解成整层缺失，[glmiss] 永远不归零，也就分不清
// 「没接上」和「接了也不画」。
//
// 关键限制：wglGetProcAddress 的返回值会进 guest rax，被翻译后的 guest 代码当**guest
// 地址** call。所以这里返回的只能是「合成的 guest 桩」地址，绝不能把 libGL 的宿主
// 指针直接交出去——那样会被当成 guest VA 执行，必崩。真正的宿主桥（把 6 个整型参数
// marshal 到 dlsym 拿到的不透明指针）要等 ANGLE / 真机那条线单独立项。
// 本文件只做两件事：名字登记进合成表（返回非 0）+ 调用计数/首次打点。
void gl_draw_note(const char* name, X64Ctx* c) {
    static std::mutex mu;
    static uint64_t n = 0;
    static int shown = 0;
    std::lock_guard<std::mutex> lk(mu);
    ++n;
    if (shown < 12) {
        ++shown;
        if (shown == 1) {
            // 一次性探测：宿主到底有没有 libGL（只影响日志，不影响返回给 guest 的值）
            void* h = dlopen("libGL.so.1", RTLD_LAZY);
            std::fprintf(stderr, "[glhost] libGL.so.1 %s\n", h ? "present" : "absent");
            if (h) {
                static const char* const kProbe[8] = {
                    "glDrawRangeElements", "glMultiDrawArrays", "glMultiDrawElements",
                    "glDrawBuffers", "glBlitFramebuffer", "glDrawArraysInstanced",
                    "glDrawElementsInstanced", "glDrawElementsBaseVertex"};
                for (int i = 0; i < 8; ++i)
                    std::fprintf(stderr, "[glhost] dlsym(\"%s\") = %p\n", kProbe[i], dlsym(h, kProbe[i]));
            }
        }
        std::fprintf(stderr, "[gldraw] %s #%llu a0=0x%llx a1=0x%llx a2=0x%llx a3=0x%llx caller=0x%llx\n",
                     name, (unsigned long long)n, (unsigned long long)arg0(c),
                     (unsigned long long)arg1(c), (unsigned long long)arg2(c),
                     (unsigned long long)arg3(c), (unsigned long long)cur_fn_va());
    } else if ((n % 200000ULL) == 0ULL) {
        std::fprintf(stderr, "[gldraw] total=%llu last=%s\n", (unsigned long long)n, name);
    }
}
void shim_OPENGL32_glBlitFramebufferANGLE(X64Ctx* c) { mew_api_hit("glBlitFramebufferANGLE"); gl_draw_note("glBlitFramebufferANGLE", c); ret0(c, 0); }
void shim_OPENGL32_glDrawArraysInstancedANGLE(X64Ctx* c) { mew_api_hit("glDrawArraysInstancedANGLE"); gl_draw_note("glDrawArraysInstancedANGLE", c); ret0(c, 0); }
void shim_OPENGL32_glDrawElementArrayAPPLE(X64Ctx* c) { mew_api_hit("glDrawElementArrayAPPLE"); gl_draw_note("glDrawElementArrayAPPLE", c); ret0(c, 0); }
void shim_OPENGL32_glDrawElementsInstancedANGLE(X64Ctx* c) { mew_api_hit("glDrawElementsInstancedANGLE"); gl_draw_note("glDrawElementsInstancedANGLE", c); ret0(c, 0); }
void shim_OPENGL32_glDrawArraysInstancedBaseInstance(X64Ctx* c) { mew_api_hit("glDrawArraysInstancedBaseInstance"); gl_draw_note("glDrawArraysInstancedBaseInstance", c); ret0(c, 0); }
void shim_OPENGL32_glDrawElementsInstancedBaseInstance(X64Ctx* c) { mew_api_hit("glDrawElementsInstancedBaseInstance"); gl_draw_note("glDrawElementsInstancedBaseInstance", c); ret0(c, 0); }
void shim_OPENGL32_glDrawElementsInstancedBaseVertexBaseInstance(X64Ctx* c) { mew_api_hit("glDrawElementsInstancedBaseVertexBaseInstance"); gl_draw_note("glDrawElementsInstancedBaseVertexBaseInstance", c); ret0(c, 0); }
void shim_OPENGL32_glDrawElementsInstancedBaseVertex(X64Ctx* c) { mew_api_hit("glDrawElementsInstancedBaseVertex"); gl_draw_note("glDrawElementsInstancedBaseVertex", c); ret0(c, 0); }
void shim_OPENGL32_glDrawRangeElementArrayAPPLE(X64Ctx* c) { mew_api_hit("glDrawRangeElementArrayAPPLE"); gl_draw_note("glDrawRangeElementArrayAPPLE", c); ret0(c, 0); }
void shim_OPENGL32_glDrawRangeElementsBaseVertex(X64Ctx* c) { mew_api_hit("glDrawRangeElementsBaseVertex"); gl_draw_note("glDrawRangeElementsBaseVertex", c); ret0(c, 0); }
void shim_OPENGL32_glMultiDrawArraysIndirectAMD(X64Ctx* c) { mew_api_hit("glMultiDrawArraysIndirectAMD"); gl_draw_note("glMultiDrawArraysIndirectAMD", c); ret0(c, 0); }
void shim_OPENGL32_glMultiDrawArraysIndirectCount(X64Ctx* c) { mew_api_hit("glMultiDrawArraysIndirectCount"); gl_draw_note("glMultiDrawArraysIndirectCount", c); ret0(c, 0); }
void shim_OPENGL32_glMultiDrawElementArrayAPPLE(X64Ctx* c) { mew_api_hit("glMultiDrawElementArrayAPPLE"); gl_draw_note("glMultiDrawElementArrayAPPLE", c); ret0(c, 0); }
void shim_OPENGL32_glMultiDrawElementsBaseVertex(X64Ctx* c) { mew_api_hit("glMultiDrawElementsBaseVertex"); gl_draw_note("glMultiDrawElementsBaseVertex", c); ret0(c, 0); }
void shim_OPENGL32_glMultiDrawElementsIndirectAMD(X64Ctx* c) { mew_api_hit("glMultiDrawElementsIndirectAMD"); gl_draw_note("glMultiDrawElementsIndirectAMD", c); ret0(c, 0); }
void shim_OPENGL32_glMultiDrawElementsIndirectCount(X64Ctx* c) { mew_api_hit("glMultiDrawElementsIndirectCount"); gl_draw_note("glMultiDrawElementsIndirectCount", c); ret0(c, 0); }
void shim_OPENGL32_glMultiDrawRangeElementArrayAPPLE(X64Ctx* c) { mew_api_hit("glMultiDrawRangeElementArrayAPPLE"); gl_draw_note("glMultiDrawRangeElementArrayAPPLE", c); ret0(c, 0); }
void shim_OPENGL32_glDrawRangeElements(X64Ctx* c) { mew_api_hit("glDrawRangeElements"); gl_draw_note("glDrawRangeElements", c); ret0(c, 0); }
void shim_OPENGL32_glMultiDrawArrays(X64Ctx* c) { mew_api_hit("glMultiDrawArrays"); gl_draw_note("glMultiDrawArrays", c); ret0(c, 0); }
void shim_OPENGL32_glMultiDrawElements(X64Ctx* c) { mew_api_hit("glMultiDrawElements"); gl_draw_note("glMultiDrawElements", c); ret0(c, 0); }
void shim_OPENGL32_glDrawBuffers(X64Ctx* c) { mew_api_hit("glDrawBuffers"); gl_draw_note("glDrawBuffers", c); ret0(c, 0); }
void shim_OPENGL32_glBlitFramebuffer(X64Ctx* c) { mew_api_hit("glBlitFramebuffer"); gl_draw_note("glBlitFramebuffer", c); ret0(c, 0); }
void shim_OPENGL32_glDrawArraysInstanced(X64Ctx* c) { mew_api_hit("glDrawArraysInstanced"); gl_draw_note("glDrawArraysInstanced", c); ret0(c, 0); }
void shim_OPENGL32_glDrawElementsInstanced(X64Ctx* c) { mew_api_hit("glDrawElementsInstanced"); gl_draw_note("glDrawElementsInstanced", c); ret0(c, 0); }
void shim_OPENGL32_glDrawElementsBaseVertex(X64Ctx* c) { mew_api_hit("glDrawElementsBaseVertex"); gl_draw_note("glDrawElementsBaseVertex", c); ret0(c, 0); }
void shim_OPENGL32_glCreateShader(X64Ctx* c) { mew_api_hit("glCreateShader");
    const uint64_t o = gl_next_obj(0x9000);
    static int lg = 0;
    if (lg++ < 8)
        std::fprintf(stderr, "[globj] glCreateShader(type=0x%x)=0x%llx caller=0x%llx\n",
                     (unsigned)arg0(c), (unsigned long long)o, (unsigned long long)cur_fn_va());
    ret0(c, o); }
void shim_OPENGL32_glShaderSource(X64Ctx* c) { mew_api_hit("glShaderSource"); ret0(c, 0); }
void shim_OPENGL32_glCompileShader(X64Ctx* c) { mew_api_hit("glCompileShader"); ret0(c, 0); }
void shim_OPENGL32_glGetShaderiv(X64Ctx* c) {
    const uint32_t pname = (uint32_t)arg1(c);
    int32_t v = 0;
    if (pname == 0x8B81u) v = 1;        // GL_COMPILE_STATUS
    else if (pname == 0x8B84u) v = 0;   // GL_INFO_LOG_LENGTH
    if (arg2(c)) mem_write<int32_t>(c, arg2(c), v);
    ret0(c, 0); }
void shim_OPENGL32_glGetShaderInfoLog(X64Ctx* c) {
    if (arg1(c)) mem_write<int32_t>(c, arg1(c), 0);
    if (arg3(c)) mem_write<int8_t>(c, arg3(c), 0);
    ret0(c, 0); }
void shim_OPENGL32_glDeleteShader(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glCreateProgram(X64Ctx* c) { mew_api_hit("glCreateProgram");
    const uint64_t o = gl_next_obj(0xA000);
    static int lg = 0;
    if (lg++ < 4)
        std::fprintf(stderr, "[globj] glCreateProgram()=0x%llx caller=0x%llx\n",
                     (unsigned long long)o, (unsigned long long)cur_fn_va());
    ret0(c, o); }
void shim_OPENGL32_glAttachShader(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glDetachShader(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glBindAttribLocation(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glLinkProgram(X64Ctx* c) { mew_api_hit("glLinkProgram"); ret0(c, 0); }
void shim_OPENGL32_glValidateProgram(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glGetProgramiv(X64Ctx* c) {
    const uint32_t pname = (uint32_t)arg1(c);
    int32_t v = 0;
    if (pname == 0x8B82u) v = 1;        // GL_LINK_STATUS
    else if (pname == 0x8B83u) v = 1;   // GL_VALIDATE_STATUS
    else if (pname == 0x8B86u) v = 0;   // GL_ACTIVE_UNIFORMS
    else if (pname == 0x8B89u) v = 0;   // GL_ACTIVE_ATTRIBUTES
    if (arg2(c)) mem_write<int32_t>(c, arg2(c), v);
    ret0(c, 0); }
void shim_OPENGL32_glGetProgramInfoLog(X64Ctx* c) {
    if (arg1(c)) mem_write<int32_t>(c, arg1(c), 0);
    if (arg3(c)) mem_write<int8_t>(c, arg3(c), 0);
    ret0(c, 0); }
void shim_OPENGL32_glUseProgram(X64Ctx* c) { mew_api_hit("glUseProgram"); ret0(c, 0); }
void shim_OPENGL32_glDeleteProgram(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glGetUniformLocation(X64Ctx* c) { ret0(c, (uint64_t)(int64_t)-1); }
void shim_OPENGL32_glGetAttribLocation(X64Ctx* c) { ret0(c, (uint64_t)(int64_t)-1); }
void shim_OPENGL32_glGenBuffers(X64Ctx* c) {
    const uint32_t n = (uint32_t)arg0(c);
    if (arg1(c))
        for (uint32_t i = 0; i < n && i < 64; ++i)
            mem_write<uint32_t>(c, arg1(c) + 4ull * i, (uint32_t)gl_next_obj(0xB000));
    ret0(c, 0); }
void shim_OPENGL32_glGenVertexArrays(X64Ctx* c) {
    const uint32_t n = (uint32_t)arg0(c);
    if (arg1(c))
        for (uint32_t i = 0; i < n && i < 64; ++i)
            mem_write<uint32_t>(c, arg1(c) + 4ull * i, (uint32_t)gl_next_obj(0xC000));
    ret0(c, 0); }
void shim_OPENGL32_glBindBuffer(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glBufferData(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glBufferSubData(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glDeleteBuffers(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glBindVertexArray(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glDeleteVertexArrays(X64Ctx* c) { ret0(c, 0); }

// ---- FBO / RBO / blend-separate 族（v111）------------------------------------
// 依据 run 46521222149（v107e）的 runner.err：
//   这 13 个名字在 wglGetProcAddress 处全部 miss（各 1 条 [glmiss]），于是槽里被写成 0；
//   引擎在渲染路径上 `call [槽]` 得到 target=0，dispatch 走「未解析导入」分支，假返回累计
//   633 万次 —— [fake-ret-caller] 前三名 0x140a497d0(2.18M) / 0x140a28a80(1.82M) /
//   0x140a29320(0.36M)，逐条 call 站点反解出来就是这一族（见 [api] indirect call ret=）。
//   glCheckFramebufferStatus 拿到 0 会被引擎判成 "framebuffer not complete"，
//   整段跳过 render target 的绘制，这是 glDraw* 至今恒 0 的第一嫌疑。
void shim_OPENGL32_glBlendEquationSeparate(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glBlendFuncSeparate(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glBindFramebuffer(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glBindRenderbuffer(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glDeleteFramebuffers(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glDeleteRenderbuffers(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glRenderbufferStorage(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glRenderbufferStorageMultisample(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glFramebufferRenderbuffer(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glFramebufferTexture2D(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glGenFramebuffers(X64Ctx* c) {
    const uint32_t n = (uint32_t)arg0(c);
    if (arg1(c))
        for (uint32_t i = 0; i < n && i < 64; ++i)
            mem_write<uint32_t>(c, arg1(c) + 4ull * i, (uint32_t)gl_next_obj(0xD000));
    ret0(c, 0); }
void shim_OPENGL32_glGenRenderbuffers(X64Ctx* c) {
    const uint32_t n = (uint32_t)arg0(c);
    if (arg1(c))
        for (uint32_t i = 0; i < n && i < 64; ++i)
            mem_write<uint32_t>(c, arg1(c) + 4ull * i, (uint32_t)gl_next_obj(0xE000));
    ret0(c, 0); }
// ---- 纹理 / attrib 族（同 v111，按 400 条 [glmiss] × 静态 call 站点筛出来的）------
// 这 10 个名字同样在 wglGetProcAddress 处 miss、槽为 0，且 .text 里确有 call [槽] 站点
// （glActiveTexture 16 处、glVertexAttribDivisor 6 处，其余各 1–2 处）。
// glGetActiveUniform 与 wglGetExtensionsStringARB 故意没补：前者要写回 len/size/type/name，
// 空实现留垃圾比返回 0 更糟；后者会改变引擎走 core 还是 APPLE 路径，属于另一个变量。
// ---- uniform setter 族（补充：这 13 个是通过 CFG 蹦床 `jmp [槽]` 调用的，
// 上一版只统计 `call [槽]` 所以漏了；槽同样在 wglGetProcAddress 处 miss 成 0，
// `jmp 0` 一样落到 dispatch 的 target=0 分支，算进 633 万假返回里）----
void shim_OPENGL32_glUniform1fv(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glUniform1iv(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glUniform2fv(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glUniform2iv(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glUniform3fv(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glUniform3iv(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glUniform4fv(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glUniform4iv(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glUniformMatrix2x4fv(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glUniform1uiv(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glUniform2uiv(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glUniform3uiv(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glUniform4uiv(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glActiveTexture(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glVertexAttribDivisor(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glFlushMappedBufferRange(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glDeleteSync(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glGenerateMipmap(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glTexBuffer(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glTexImage3D(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glTexSubImage3D(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glCompressedTexSubImage3D(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glCheckFramebufferStatus(X64Ctx* c) {
    // 必须回 GL_FRAMEBUFFER_COMPLETE(0x8CD5)：回 0 等于 GL_FRAMEBUFFER_UNSUPPORTED 的近亲，
    // 引擎会直接放弃这个 render target。打进 API 表，下一轮一眼看到它被调了多少次。
    mew_api_hit("glCheckFramebufferStatus");
    ret0(c, 0x8CD5u); }
void shim_OPENGL32_glVertexAttribPointer(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glEnableVertexAttribArray(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glDisableVertexAttribArray(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glUniform1i(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glUniform1f(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glUniform2f(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glUniform3f(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glUniform4f(X64Ctx* c) { ret0(c, 0); }
void shim_OPENGL32_glUniformMatrix4fv(X64Ctx* c) { ret0(c, 0); }

RecompFn lookup_api(const char* name) {
    static const DynApi kApis[] = {
        // 这四个早就实现了，但一直没进 lookup_api —— 于是 CRT 的
        // GetProcAddress("GetLocaleInfoEx"/"CompareStringEx"/"LCMapStringEx"/
        // "AreFileApisANSI") 全都返回 0（run 45985646254 的 unmapped 清单）。
        {"GetLocaleInfoEx", shim_KERNEL32_GetLocaleInfoEx},
        {"CompareStringEx", shim_KERNEL32_CompareStringEx},
        {"LCMapStringEx", shim_KERNEL32_LCMapStringEx},
        {"AreFileApisANSI", shim_KERNEL32_AreFileApisANSI},
        // steam_api64：GetProcAddress 也会问这三个名字（0x1409b5380 走的就是动态路径）
        {"SteamAPI_RestartAppIfNecessary", shim_STEAM_API64_SteamAPI_RestartAppIfNecessary},
        {"SteamInternal_SteamAPI_Init", shim_STEAM_API64_SteamInternal_SteamAPI_Init},
        {"SteamInternal_ContextInit", shim_STEAM_API64_SteamInternal_ContextInit},
        {"InitializeCriticalSectionAndSpinCount", shim_KERNEL32_InitializeCriticalSectionAndSpinCount},
        {"InitializeCriticalSection", shim_KERNEL32_InitializeCriticalSectionAndSpinCount},
        {"InitializeCriticalSectionEx", shim_KERNEL32_InitializeCriticalSectionAndSpinCount},
        {"EnterCriticalSection", shim_KERNEL32_EnterCriticalSection},
        {"LeaveCriticalSection", shim_KERNEL32_LeaveCriticalSection},
        {"DeleteCriticalSection", shim_KERNEL32_DeleteCriticalSection},
        {"TryEnterCriticalSection", shim_KERNEL32_TryEnterCriticalSection},
        {"GetSystemTimeAsFileTime", shim_KERNEL32_GetSystemTimeAsFileTime},
        {"GetSystemTimePreciseAsFileTime", shim_KERNEL32_GetSystemTimePreciseAsFileTime},
        {"QueryPerformanceCounter", shim_KERNEL32_QueryPerformanceCounter},
        {"QueryPerformanceFrequency", shim_KERNEL32_QueryPerformanceFrequency},
        {"GetCurrentThreadId", shim_KERNEL32_GetCurrentThreadId},
        {"GetCurrentProcessId", shim_KERNEL32_GetCurrentProcessId},
        {"GetCurrentThread", shim_KERNEL32_GetCurrentThread},
        {"GetCurrentProcess", shim_KERNEL32_GetCurrentProcess},
        // 条件变量 / SRW 锁：实现了但一直没登记（run 46023439342 卡死点的直接嫌疑）。
        // 现在 SleepConditionVariableSRW 按单线程语义立即超时返回，不再死等。
        {"SleepConditionVariableSRW", shim_KERNEL32_SleepConditionVariableSRW},
        {"SleepConditionVariableCS", shim_KERNEL32_SleepConditionVariableCS},
        {"WakeConditionVariable", shim_KERNEL32_WakeConditionVariable},
        {"WakeAllConditionVariable", shim_KERNEL32_WakeAllConditionVariable},
        {"InitializeSRWLock", shim_KERNEL32_InitializeSRWLock},
        {"InitializeConditionVariable", shim_KERNEL32_InitializeConditionVariable},
        {"AcquireSRWLockExclusive", shim_KERNEL32_AcquireSRWLockExclusive},
        {"AcquireSRWLockShared", shim_KERNEL32_AcquireSRWLockShared},
        {"ReleaseSRWLockExclusive", shim_KERNEL32_ReleaseSRWLockExclusive},
        {"ReleaseSRWLockShared", shim_KERNEL32_ReleaseSRWLockShared},
        {"TryAcquireSRWLockExclusive", shim_KERNEL32_TryAcquireSRWLockExclusive},
        {"TryAcquireSRWLockShared", shim_KERNEL32_TryAcquireSRWLockShared},
        {"Sleep", shim_KERNEL32_Sleep},
        {"SleepEx", shim_KERNEL32_Sleep},
        {"GetTickCount", shim_KERNEL32_GetTickCount},
        {"GetTickCount64", shim_KERNEL32_GetTickCount64},
        {"CreateEventW", shim_KERNEL32_CreateEventW},
        {"SetEvent", shim_KERNEL32_SetEvent},
        {"ResetEvent", shim_KERNEL32_ResetEvent},
        {"WaitForSingleObject", shim_KERNEL32_WaitForSingleObject},
        {"WaitForMultipleObjects", shim_KERNEL32_WaitForMultipleObjects},
        {"CreateThread", shim_KERNEL32_CreateThread},
        {"TlsAlloc", shim_KERNEL32_TlsAlloc},
        {"TlsFree", shim_KERNEL32_TlsFree},
        {"TlsGetValue", shim_KERNEL32_TlsGetValue},
        {"TlsSetValue", shim_KERNEL32_TlsSetValue},
        {"VirtualAlloc", shim_KERNEL32_VirtualAlloc},
        {"VirtualFree", shim_KERNEL32_VirtualFree},
        {"VirtualProtect", shim_KERNEL32_VirtualProtect},
        {"HeapAlloc", shim_KERNEL32_HeapAlloc},
        {"HeapFree", shim_KERNEL32_HeapFree},
        {"HeapReAlloc", shim_KERNEL32_HeapReAlloc},
        {"HeapSize", shim_KERNEL32_HeapSize},
        {"HeapValidate", shim_KERNEL32_HeapValidate},
        {"HeapCompact", shim_KERNEL32_HeapCompact},
        {"HeapCreate", shim_KERNEL32_HeapCreate},
        {"HeapDestroy", shim_KERNEL32_HeapDestroy},
        {"HeapSetInformation", shim_KERNEL32_HeapSetInformation},
        {"HeapQueryInformation", shim_KERNEL32_HeapQueryInformation},
        {"GetProcessHeap", shim_KERNEL32_GetProcessHeap},
        {"CloseHandle", shim_KERNEL32_CloseHandle},
        {"ReadFile", shim_KERNEL32_ReadFile},
        {"WriteFile", shim_KERNEL32_WriteFile},
        {"SetFilePointerEx", shim_KERNEL32_SetFilePointerEx},
        {"GetFileSizeEx", shim_KERNEL32_GetFileSizeEx},
        {"GetFileSize", shim_KERNEL32_GetFileSize},
        {"GetFileType", shim_KERNEL32_GetFileType},
        {"FlushFileBuffers", shim_KERNEL32_FlushFileBuffers},
        {"CreateFileW", shim_KERNEL32_CreateFileW},
        {"CreateFileA", shim_KERNEL32_CreateFileA},
        {"FindFirstFileExW", shim_KERNEL32_FindFirstFileExW},
        {"GetFileAttributesExW", shim_KERNEL32_GetFileAttributesExW},
        {"SetProcessDPIAware", shim_USER32_SetProcessDPIAware},
        {"SetProcessDpiAwarenessContext", shim_USER32_SetProcessDpiAwarenessContext},
        {"SetThreadDpiAwarenessContext", shim_USER32_SetThreadDpiAwarenessContext},
        {"GetThreadDpiAwarenessContext", shim_USER32_GetThreadDpiAwarenessContext},
        {"GetAwarenessFromDpiAwarenessContext", shim_USER32_GetAwarenessFromDpiAwarenessContext},
        {"AreDpiAwarenessContextsEqual", shim_USER32_AreDpiAwarenessContextsEqual},
        {"IsValidDpiAwarenessContext", shim_USER32_IsValidDpiAwarenessContext},
        {"RegisterTouchWindow", shim_USER32_RegisterTouchWindow},
        {"GetTouchInputInfo", shim_USER32_GetTouchInputInfo},
        {"CloseTouchInputHandle", shim_USER32_CloseTouchInputHandle},
        {"GetFullPathNameW", shim_KERNEL32_GetFullPathNameW},
        {"LocalAlloc", shim_KERNEL32_LocalAlloc},
        {"LocalFree", shim_KERNEL32_LocalFree},
        {"GetFileAttributesW", shim_KERNEL32_GetFileAttributesW},
        {"SetEndOfFile", shim_KERNEL32_SetEndOfFile},
        {"GetModuleHandleExW", shim_KERNEL32_GetModuleHandleExW},
        {"GetModuleHandleExA", shim_KERNEL32_GetModuleHandleExA},
        {"GetModuleHandleW", shim_KERNEL32_GetModuleHandleW},
        {"GetModuleHandleA", shim_KERNEL32_GetModuleHandleA},
        {"GetModuleFileNameW", shim_KERNEL32_GetModuleFileNameW},
        {"OutputDebugStringA", shim_KERNEL32_OutputDebugStringA},
        {"OutputDebugStringW", shim_KERNEL32_OutputDebugStringW},
        {"IsDebuggerPresent", shim_KERNEL32_IsDebuggerPresent},
        {"RaiseException", shim_KERNEL32_RaiseException},
        {"RtlUnwind", shim_KERNEL32_RtlUnwind},
        {"FlsAlloc", shim_KERNEL32_FlsAlloc},
        {"FlsFree", shim_KERNEL32_FlsFree},
        {"FlsGetValue", shim_KERNEL32_FlsGetValue},
        {"FlsSetValue", shim_KERNEL32_FlsSetValue},
        {"RtlCaptureContext", shim_KERNEL32_RtlCaptureContext},
        {"RtlLookupFunctionEntry", shim_KERNEL32_RtlLookupFunctionEntry},
        {"RtlVirtualUnwind", shim_KERNEL32_RtlVirtualUnwind},
        {"RtlPcToFileHeader", shim_KERNEL32_RtlPcToFileHeader},
        {"AppPolicyGetProcessTerminationMethod", shim_KERNEL32_AppPolicyGetProcessTerminationMethod},
        {"EncodePointer", shim_KERNEL32_EncodePointer},
        {"DecodePointer", shim_KERNEL32_DecodePointer},
        {"GetCommandLineA", shim_KERNEL32_GetCommandLineA},
        {"GetCommandLineW", shim_KERNEL32_GetCommandLineW},
        {"CommandLineToArgvW", shim_SHELL32_CommandLineToArgvW},
        {"GetEnvironmentStringsW", shim_KERNEL32_GetEnvironmentStringsW},
        {"FreeEnvironmentStringsW", shim_KERNEL32_FreeEnvironmentStringsW},
        {"GetStartupInfoW", shim_KERNEL32_GetStartupInfoW},
        {"IsProcessorFeaturePresent", shim_KERNEL32_IsProcessorFeaturePresent},
        {"GetStdHandle", shim_KERNEL32_GetStdHandle},
        {"GetFileType", shim_KERNEL32_GetFileType},
        {"GetSystemInfo", shim_KERNEL32_GetSystemInfo},
        {"InitializeSListHead", shim_KERNEL32_InitializeSListHead},
        {"SetUnhandledExceptionFilter", shim_KERNEL32_SetUnhandledExceptionFilter},
        {"UnhandledExceptionFilter", shim_KERNEL32_UnhandledExceptionFilter},
        {"IsProcessorFeaturePresent", shim_KERNEL32_IsProcessorFeaturePresent},
        {"ExitProcess", shim_KERNEL32_ExitProcess},
        {"GetLastError", shim_KERNEL32_GetLastError},
        {"SetLastError", shim_KERNEL32_SetLastError},
        {"SwitchToThread", shim_KERNEL32_SwitchToThread},
        {"SetThreadPriority", shim_KERNEL32_SetThreadPriority},
        {"GetACP", shim_KERNEL32_GetACP},
        // 这两条以前是重复登记（lookup_api 只取第一条，第二条永远查不到）：
        // SRW 版在上面「条件变量 / SRW 锁」那组已经登记，CS 版以前还别名到 SRW，
        // 导致 CS 的地址永远找不到槽。现在只保留上面那组，CS 走真正的 CS 实现。
        {"WakeConditionVariable", shim_KERNEL32_WakeConditionVariable},
        {"WakeAllConditionVariable", shim_KERNEL32_WakeAllConditionVariable},
        {"GetOEMCP", shim_KERNEL32_GetOEMCP},
        {"GetCPInfo", shim_KERNEL32_GetCPInfo},
        {"GetStringTypeW", shim_KERNEL32_GetStringTypeW},
        {"LCMapStringW", shim_KERNEL32_LCMapStringW},
        {"IsValidCodePage", shim_KERNEL32_IsValidCodePage},
        {"IsValidLocale", shim_KERNEL32_IsValidLocale},
        {"WideCharToMultiByte", shim_KERNEL32_WideCharToMultiByte},
        {"MultiByteToWideChar", shim_KERNEL32_MultiByteToWideChar},
        // 错误弹窗一族：SDL3 的 SDL_ShowSimpleMessageBox 优先走 TaskDialogIndirect，
        // 取不到才回落 MessageBoxW/A。三个名字都要登记，否则 SDL 只走自绘旧框。
        // 注意：9cde606 那次提交把这段定义连同登记一起删掉了（基于旧版文件打的补丁），
        // 这里按原样恢复。
        {"TaskDialogIndirect", shim_COMCTL32_TaskDialogIndirect},
        {"MessageBoxA", shim_USER32_MessageBoxA},
        {"MessageBoxW", shim_USER32_MessageBoxW},
        // ---- 像素格式 + 假 GL（引擎动态表要的 5 个 GDI32 + 27 个 gl*/wgl*）----
        {"ChoosePixelFormat", shim_GDI32_ChoosePixelFormat},
        {"SetPixelFormat", shim_GDI32_SetPixelFormat},
        {"GetPixelFormat", shim_GDI32_GetPixelFormat},
        {"DescribePixelFormat", shim_GDI32_DescribePixelFormat},
        {"SwapBuffers", shim_GDI32_SwapBuffers},
        {"wglCreateContext", shim_OPENGL32_wglCreateContext},
        {"wglCreateContextAttribsARB", shim_OPENGL32_wglCreateContextAttribsARB},
        {"wglMakeCurrent", shim_OPENGL32_wglMakeCurrent},
        {"wglDeleteContext", shim_OPENGL32_wglDeleteContext},
        {"wglGetCurrentContext", shim_OPENGL32_wglGetCurrentContext},
        {"wglGetCurrentDC", shim_OPENGL32_wglGetCurrentDC},
        {"wglSwapBuffers", shim_OPENGL32_wglSwapBuffers},
        {"wglSwapIntervalEXT", shim_OPENGL32_wglSwapIntervalEXT},
        {"wglGetProcAddress", shim_OPENGL32_wglGetProcAddress},
        {"wglChoosePixelFormatARB", shim_OPENGL32_wglChoosePixelFormatARB},
        {"wglGetPixelFormatAttribivARB", shim_OPENGL32_wglGetPixelFormatAttribivARB},
        {"wglGetPixelFormatAttribfvARB", shim_OPENGL32_wglGetPixelFormatAttribfvARB},
        {"gl_generic_noop", shim_OPENGL32_gl_generic_noop},
        {"glBlitFramebufferANGLE", shim_OPENGL32_glBlitFramebufferANGLE},
        {"glDrawArraysInstancedANGLE", shim_OPENGL32_glDrawArraysInstancedANGLE},
        {"glDrawElementArrayAPPLE", shim_OPENGL32_glDrawElementArrayAPPLE},
        {"glDrawElementsInstancedANGLE", shim_OPENGL32_glDrawElementsInstancedANGLE},
        {"glDrawArraysInstancedBaseInstance", shim_OPENGL32_glDrawArraysInstancedBaseInstance},
        {"glDrawElementsInstancedBaseInstance", shim_OPENGL32_glDrawElementsInstancedBaseInstance},
        {"glDrawElementsInstancedBaseVertexBaseInstance", shim_OPENGL32_glDrawElementsInstancedBaseVertexBaseInstance},
        {"glDrawElementsInstancedBaseVertex", shim_OPENGL32_glDrawElementsInstancedBaseVertex},
        {"glDrawRangeElementArrayAPPLE", shim_OPENGL32_glDrawRangeElementArrayAPPLE},
        {"glDrawRangeElementsBaseVertex", shim_OPENGL32_glDrawRangeElementsBaseVertex},
        {"glMultiDrawArraysIndirectAMD", shim_OPENGL32_glMultiDrawArraysIndirectAMD},
        {"glMultiDrawArraysIndirectCount", shim_OPENGL32_glMultiDrawArraysIndirectCount},
        {"glMultiDrawElementArrayAPPLE", shim_OPENGL32_glMultiDrawElementArrayAPPLE},
        {"glMultiDrawElementsBaseVertex", shim_OPENGL32_glMultiDrawElementsBaseVertex},
        {"glMultiDrawElementsIndirectAMD", shim_OPENGL32_glMultiDrawElementsIndirectAMD},
        {"glMultiDrawElementsIndirectCount", shim_OPENGL32_glMultiDrawElementsIndirectCount},
        {"glMultiDrawRangeElementArrayAPPLE", shim_OPENGL32_glMultiDrawRangeElementArrayAPPLE},
        {"glDrawRangeElements", shim_OPENGL32_glDrawRangeElements},
        {"glMultiDrawArrays", shim_OPENGL32_glMultiDrawArrays},
        {"glMultiDrawElements", shim_OPENGL32_glMultiDrawElements},
        {"glDrawBuffers", shim_OPENGL32_glDrawBuffers},
        {"glBlitFramebuffer", shim_OPENGL32_glBlitFramebuffer},
        {"glDrawArraysInstanced", shim_OPENGL32_glDrawArraysInstanced},
        {"glDrawElementsInstanced", shim_OPENGL32_glDrawElementsInstanced},
        {"glDrawElementsBaseVertex", shim_OPENGL32_glDrawElementsBaseVertex},
        {"glCreateShader", shim_OPENGL32_glCreateShader},
        {"glShaderSource", shim_OPENGL32_glShaderSource},
        {"glCompileShader", shim_OPENGL32_glCompileShader},
        {"glGetShaderiv", shim_OPENGL32_glGetShaderiv},
        {"glGetShaderInfoLog", shim_OPENGL32_glGetShaderInfoLog},
        {"glDeleteShader", shim_OPENGL32_glDeleteShader},
        {"glCreateProgram", shim_OPENGL32_glCreateProgram},
        {"glAttachShader", shim_OPENGL32_glAttachShader},
        {"glDetachShader", shim_OPENGL32_glDetachShader},
        {"glBindAttribLocation", shim_OPENGL32_glBindAttribLocation},
        {"glLinkProgram", shim_OPENGL32_glLinkProgram},
        {"glValidateProgram", shim_OPENGL32_glValidateProgram},
        {"glGetProgramiv", shim_OPENGL32_glGetProgramiv},
        {"glGetProgramInfoLog", shim_OPENGL32_glGetProgramInfoLog},
        {"glUseProgram", shim_OPENGL32_glUseProgram},
        {"glDeleteProgram", shim_OPENGL32_glDeleteProgram},
        {"glGetUniformLocation", shim_OPENGL32_glGetUniformLocation},
        {"glGetAttribLocation", shim_OPENGL32_glGetAttribLocation},
        {"glGenBuffers", shim_OPENGL32_glGenBuffers},
        {"glGenVertexArrays", shim_OPENGL32_glGenVertexArrays},
        {"glBindBuffer", shim_OPENGL32_glBindBuffer},
        {"glBufferData", shim_OPENGL32_glBufferData},
        {"glBufferSubData", shim_OPENGL32_glBufferSubData},
        {"glDeleteBuffers", shim_OPENGL32_glDeleteBuffers},
        {"glBindVertexArray", shim_OPENGL32_glBindVertexArray},
        {"glDeleteVertexArrays", shim_OPENGL32_glDeleteVertexArrays},
        {"glBlendEquationSeparate", shim_OPENGL32_glBlendEquationSeparate},
        {"glBlendFuncSeparate", shim_OPENGL32_glBlendFuncSeparate},
        {"glBindFramebuffer", shim_OPENGL32_glBindFramebuffer},
        {"glBindRenderbuffer", shim_OPENGL32_glBindRenderbuffer},
        {"glDeleteFramebuffers", shim_OPENGL32_glDeleteFramebuffers},
        {"glDeleteRenderbuffers", shim_OPENGL32_glDeleteRenderbuffers},
        {"glRenderbufferStorage", shim_OPENGL32_glRenderbufferStorage},
        {"glRenderbufferStorageMultisample", shim_OPENGL32_glRenderbufferStorageMultisample},
        {"glFramebufferRenderbuffer", shim_OPENGL32_glFramebufferRenderbuffer},
        {"glFramebufferTexture2D", shim_OPENGL32_glFramebufferTexture2D},
        {"glGenFramebuffers", shim_OPENGL32_glGenFramebuffers},
        {"glGenRenderbuffers", shim_OPENGL32_glGenRenderbuffers},
        {"glCheckFramebufferStatus", shim_OPENGL32_glCheckFramebufferStatus},
        {"glActiveTexture", shim_OPENGL32_glActiveTexture},
        {"glVertexAttribDivisor", shim_OPENGL32_glVertexAttribDivisor},
        {"glFlushMappedBufferRange", shim_OPENGL32_glFlushMappedBufferRange},
        {"glDeleteSync", shim_OPENGL32_glDeleteSync},
        {"glGenerateMipmap", shim_OPENGL32_glGenerateMipmap},
        {"glTexBuffer", shim_OPENGL32_glTexBuffer},
        {"glTexImage3D", shim_OPENGL32_glTexImage3D},
        {"glTexSubImage3D", shim_OPENGL32_glTexSubImage3D},
        {"glCompressedTexSubImage3D", shim_OPENGL32_glCompressedTexSubImage3D},
        {"glUniform1fv", shim_OPENGL32_glUniform1fv},
        {"glUniform1iv", shim_OPENGL32_glUniform1iv},
        {"glUniform2fv", shim_OPENGL32_glUniform2fv},
        {"glUniform2iv", shim_OPENGL32_glUniform2iv},
        {"glUniform3fv", shim_OPENGL32_glUniform3fv},
        {"glUniform3iv", shim_OPENGL32_glUniform3iv},
        {"glUniform4fv", shim_OPENGL32_glUniform4fv},
        {"glUniform4iv", shim_OPENGL32_glUniform4iv},
        {"glUniformMatrix2x4fv", shim_OPENGL32_glUniformMatrix2x4fv},
        {"glUniform1uiv", shim_OPENGL32_glUniform1uiv},
        {"glUniform2uiv", shim_OPENGL32_glUniform2uiv},
        {"glUniform3uiv", shim_OPENGL32_glUniform3uiv},
        {"glUniform4uiv", shim_OPENGL32_glUniform4uiv},
        {"glVertexAttribPointer", shim_OPENGL32_glVertexAttribPointer},
        {"glEnableVertexAttribArray", shim_OPENGL32_glEnableVertexAttribArray},
        {"glDisableVertexAttribArray", shim_OPENGL32_glDisableVertexAttribArray},
        {"glUniform1i", shim_OPENGL32_glUniform1i},
        {"glUniform1f", shim_OPENGL32_glUniform1f},
        {"glUniform2f", shim_OPENGL32_glUniform2f},
        {"glUniform3f", shim_OPENGL32_glUniform3f},
        {"glUniform4f", shim_OPENGL32_glUniform4f},
        {"glUniformMatrix4fv", shim_OPENGL32_glUniformMatrix4fv},
        {"glGetString", shim_OPENGL32_glGetString},
        {"glGetIntegerv", shim_OPENGL32_glGetIntegerv},
        {"glGenTextures", shim_OPENGL32_glGenTextures},
        {"glBindTexture", shim_OPENGL32_glBindTexture},
        {"glBlendFunc", shim_OPENGL32_glBlendFunc},
        {"glClear", shim_OPENGL32_glClear},
        {"glClearColor", shim_OPENGL32_glClearColor},
        {"glColorMask", shim_OPENGL32_glColorMask},
        {"glCopyTexSubImage2D", shim_OPENGL32_glCopyTexSubImage2D},
        {"glDeleteTextures", shim_OPENGL32_glDeleteTextures},
        {"glDepthMask", shim_OPENGL32_glDepthMask},
        {"glDisable", shim_OPENGL32_glDisable},
        {"glDrawArrays", shim_OPENGL32_glDrawArrays},
        {"glEnable", shim_OPENGL32_glEnable},
        {"glLineWidth", shim_OPENGL32_glLineWidth},
        {"glPixelStorei", shim_OPENGL32_glPixelStorei},
        {"glPointSize", shim_OPENGL32_glPointSize},
        {"glPolygonMode", shim_OPENGL32_glPolygonMode},
        {"glScissor", shim_OPENGL32_glScissor},
        {"glStencilFunc", shim_OPENGL32_glStencilFunc},
        {"glStencilMask", shim_OPENGL32_glStencilMask},
        {"glStencilOp", shim_OPENGL32_glStencilOp},
        {"glTexImage2D", shim_OPENGL32_glTexImage2D},
        {"glTexParameteri", shim_OPENGL32_glTexParameteri},
        {"glViewport", shim_OPENGL32_glViewport},
        // ---- 动态表剩余高频：绘制 / 输入 / 图标 / 注册表 / COM ----
        {"BeginPaint", shim_USER32_BeginPaint},
        {"EndPaint", shim_USER32_EndPaint},
        {"GetUpdateRect", shim_USER32_GetUpdateRect},
        {"InvalidateRect", shim_USER32_InvalidateRect},
        {"ValidateRect", shim_USER32_ValidateRect},
        {"FillRect", shim_USER32_FillRect},
        {"GetFocus", shim_USER32_GetFocus},
        {"SetFocus", shim_USER32_SetFocus},
        {"GetCursorPos", shim_USER32_GetCursorPos},
        {"SetTimer", shim_USER32_SetTimer},
        {"KillTimer", shim_USER32_KillTimer},
        {"GetQueueStatus", shim_USER32_GetQueueStatus},
        {"RegisterRawInputDevices", shim_USER32_RegisterRawInputDevices},
        {"GetRawInputData", shim_USER32_GetRawInputData},
        {"GetRawInputBuffer", shim_USER32_GetRawInputBuffer},
        {"LoadIconW", shim_USER32_LoadIconW},
        {"CreateIconIndirect", shim_USER32_CreateIconIndirect},
        {"DestroyIcon", shim_USER32_DestroyIcon},
        {"DestroyCursor", shim_USER32_DestroyCursor},
        {"TrackMouseEvent", shim_USER32_TrackMouseEvent},
        {"GetClassInfoExW", shim_USER32_GetClassInfoExW},
        {"UnregisterClassW", shim_USER32_UnregisterClassW},
        {"UnregisterClassA", shim_USER32_UnregisterClassA},
        {"RegisterClassExA", shim_USER32_RegisterClassExA},
        {"GetPropW", shim_USER32_GetPropW},
        {"SetPropW", shim_USER32_SetPropW},
        {"RemovePropW", shim_USER32_RemovePropW},
        {"GetDoubleClickTime", shim_USER32_GetDoubleClickTime},
        {"MapVirtualKeyW", shim_USER32_MapVirtualKeyW},
        {"MapVirtualKeyA", shim_USER32_MapVirtualKeyA},
        {"MonitorFromPoint", shim_USER32_MonitorFromPoint},
        {"SetRectEmpty", shim_USER32_SetRectEmpty},
        {"RegOpenKeyExW", shim_ADVAPI32_RegOpenKeyExW},
        {"RegQueryValueExW", shim_ADVAPI32_RegQueryValueExW},
        {"RegCloseKey", shim_ADVAPI32_RegCloseKey},
        {"CoInitializeEx", shim_OLE32_CoInitializeEx},
        {"OleInitialize", shim_OLE32_OleInitialize},
        {"CoUninitialize", shim_OLE32_CoUninitialize},
        {"OleUninitialize", shim_OLE32_OleUninitialize},
        // ---- 引擎自带动态 API 表（455 个名字）里「有强垫片但没登记」的 159 个 ----
        // 引擎不只用导入表，它还走自己的函数指针表：`jmp [.data 槽]` → 槽里是
        // 「{u16 id}{name}」描述符（0x140e3f000 起 910 项），解析失败就把 0 当函数调。
        // run 46055985114 的 `title="ERROR" content="Could not create window: "`
        // （SDL_GetError() 为空）就是这么来的：CreateWindowExW 在这里查到 0，
        // 引擎的建窗调用变成「返回 0」，而 SDL 侧根本没参与，所以没有错误串。
        // 这一批按「动态表 ∩ 强垫片 − 已登记」算出来，机械补齐。
        {"AddVectoredExceptionHandler", shim_KERNEL32_AddVectoredExceptionHandler},
        {"AdjustWindowRectEx", shim_USER32_AdjustWindowRectEx},
        {"AttachConsole", shim_KERNEL32_AttachConsole},
        {"CallWindowProcW", shim_USER32_CallWindowProcW},
        {"ChangeDisplaySettingsExW", shim_USER32_ChangeDisplaySettingsExW},
        {"ClientToScreen", shim_USER32_ClientToScreen},
        {"ClipCursor", shim_USER32_ClipCursor},
        {"CloseClipboard", shim_USER32_CloseClipboard},
        {"CloseThreadpoolWork", shim_KERNEL32_CloseThreadpoolWork},
        {"CompareStringA", shim_KERNEL32_CompareStringA},
        {"CompareStringW", shim_KERNEL32_CompareStringW},
        {"CreateCompatibleDC", shim_GDI32_CreateCompatibleDC},
        {"CreateDCW", shim_GDI32_CreateDCW},
        {"CreateDCA", shim_GDI32_CreateDCA},
        {"CreateDirectoryW", shim_KERNEL32_CreateDirectoryW},
        {"CreateFontIndirectW", shim_GDI32_CreateFontIndirectW},
        {"CreateIconFromResource", shim_USER32_CreateIconFromResource},
        {"CreateMutexW", shim_KERNEL32_CreateMutexW},
        {"CreateSemaphoreW", shim_KERNEL32_CreateSemaphoreW},
        {"CreateThreadpoolWork", shim_KERNEL32_CreateThreadpoolWork},
        {"CreateWindowExA", shim_USER32_CreateWindowExA},
        {"CreateWindowExW", shim_USER32_CreateWindowExW},
        {"DefWindowProcW", shim_USER32_DefWindowProcW},
        {"DeleteDC", shim_GDI32_DeleteDC},
        {"DeleteFileW", shim_KERNEL32_DeleteFileW},
        {"DeleteObject", shim_GDI32_DeleteObject},
        {"DestroyWindow", shim_USER32_DestroyWindow},
        {"DeviceIoControl", shim_KERNEL32_DeviceIoControl},
        {"DialogBoxIndirectParamW", shim_USER32_DialogBoxIndirectParamW},
        {"DispatchMessageW", shim_USER32_DispatchMessageW},
        {"DrawTextW", shim_USER32_DrawTextW},
        {"EmptyClipboard", shim_USER32_EmptyClipboard},
        {"EnableWindow", shim_USER32_EnableWindow},
        {"EndDialog", shim_USER32_EndDialog},
        {"EnumClipboardFormats", shim_USER32_EnumClipboardFormats},
        {"EnumDisplayDevicesW", shim_USER32_EnumDisplayDevicesW},
        {"EnumDisplayMonitors", shim_USER32_EnumDisplayMonitors},
        {"EnumDisplaySettingsW", shim_USER32_EnumDisplaySettingsW},
        {"EnumResourceNamesW", shim_KERNEL32_EnumResourceNamesW},
        {"EnumSystemLocalesW", shim_KERNEL32_EnumSystemLocalesW},
        {"ExitThread", shim_KERNEL32_ExitThread},
        {"FindClose", shim_KERNEL32_FindClose},
        {"FindFirstFileW", shim_KERNEL32_FindFirstFileW},
        {"FindNextFileW", shim_KERNEL32_FindNextFileW},
        {"FlashWindowEx", shim_USER32_FlashWindowEx},
        {"FormatMessageA", shim_KERNEL32_FormatMessageA},
        {"FormatMessageW", shim_KERNEL32_FormatMessageW},
        {"FreeLibrary", shim_KERNEL32_FreeLibrary},
        {"FreeLibraryAndExitThread", shim_KERNEL32_FreeLibraryAndExitThread},
        {"FreeLibraryWhenCallbackReturns", shim_KERNEL32_FreeLibraryWhenCallbackReturns},
        {"GetAsyncKeyState", shim_USER32_GetAsyncKeyState},
        {"GetClientRect", shim_USER32_GetClientRect},
        {"GetClipCursor", shim_USER32_GetClipCursor},
        {"GetClipboardData", shim_USER32_GetClipboardData},
        {"GetClipboardSequenceNumber", shim_USER32_GetClipboardSequenceNumber},
        {"GetConsoleMode", shim_KERNEL32_GetConsoleMode},
        {"GetConsoleOutputCP", shim_KERNEL32_GetConsoleOutputCP},
        {"GetCurrentDirectoryW", shim_KERNEL32_GetCurrentDirectoryW},
        {"GetDC", shim_USER32_GetDC},
        // 最后 8 个空桩（UNIMPL API distinct=8 total=22）
        {"GetMenu", shim_USER32_GetMenu},
        {"RegisterClipboardFormatW", shim_USER32_RegisterClipboardFormatW},
        {"RegisterDeviceNotificationW", shim_USER32_RegisterDeviceNotificationW},
        {"RegisterDragDrop", shim_OLE32_RegisterDragDrop},
        {"RevokeDragDrop", shim_OLE32_RevokeDragDrop},
        {"CoTaskMemFree", shim_OLE32_CoTaskMemFree},
        {"CoCreateInstance", shim_OLE32_CoCreateInstance},
        {"GetICMProfileW", shim_GDI32_GetICMProfileW},
        {"GetDesktopWindow", shim_USER32_GetDesktopWindow},
        {"GetDeviceCaps", shim_GDI32_GetDeviceCaps},
        {"GetDlgItem", shim_USER32_GetDlgItem},
        {"GetEnvironmentVariableA", shim_KERNEL32_GetEnvironmentVariableA},
        {"GetExitCodeThread", shim_KERNEL32_GetExitCodeThread},
        {"GetForegroundWindow", shim_USER32_GetForegroundWindow},
        {"GetKeyState", shim_USER32_GetKeyState},
        {"GetKeyboardLayout", shim_USER32_GetKeyboardLayout},
        {"GetKeyboardState", shim_USER32_GetKeyboardState},
        {"GetLocaleInfoA", shim_KERNEL32_GetLocaleInfoA},
        {"GetLocaleInfoW", shim_KERNEL32_GetLocaleInfoW},
        {"GetLogicalDrives", shim_KERNEL32_GetLogicalDrives},
        {"GetMessageExtraInfo", shim_USER32_GetMessageExtraInfo},
        {"GetMessagePos", shim_USER32_GetMessagePos},
        {"GetMessageTime", shim_USER32_GetMessageTime},
        {"GetMessageW", shim_USER32_GetMessageW},
        {"GetModuleFileNameA", shim_KERNEL32_GetModuleFileNameA},
        {"GetMonitorInfoW", shim_USER32_GetMonitorInfoW},
        {"GetNativeSystemInfo", shim_KERNEL32_GetNativeSystemInfo},
        {"GetProcAddress", shim_KERNEL32_GetProcAddress},
        {"GetRawInputDeviceInfoA", shim_USER32_GetRawInputDeviceInfoA},
        {"GetRawInputDeviceList", shim_USER32_GetRawInputDeviceList},
        {"GetSystemMetrics", shim_USER32_GetSystemMetrics},
        {"GetSystemTime", shim_KERNEL32_GetSystemTime},
        {"GetTextExtentPoint32A", shim_GDI32_GetTextExtentPoint32A},
        {"GetTextMetricsW", shim_GDI32_GetTextMetricsW},
        {"GetTimeZoneInformation", shim_KERNEL32_GetTimeZoneInformation},
        {"GetUserDefaultLCID", shim_KERNEL32_GetUserDefaultLCID},
        {"GetWindowLongPtrW", shim_USER32_GetWindowLongPtrW},
        {"GetWindowLongW", shim_USER32_GetWindowLongW},
        {"GetWindowPlacement", shim_USER32_GetWindowPlacement},
        {"GetWindowRect", shim_USER32_GetWindowRect},
        {"GetWindowTextLengthW", shim_USER32_GetWindowTextLengthW},
        {"GetWindowTextW", shim_USER32_GetWindowTextW},
        {"GetWindowThreadProcessId", shim_USER32_GetWindowThreadProcessId},
        {"GlobalAlloc", shim_KERNEL32_GlobalAlloc},
        {"GlobalFree", shim_KERNEL32_GlobalFree},
        {"GlobalLock", shim_KERNEL32_GlobalLock},
        {"GlobalMemoryStatusEx", shim_KERNEL32_GlobalMemoryStatusEx},
        {"GlobalSize", shim_KERNEL32_GlobalSize},
        {"GlobalUnlock", shim_KERNEL32_GlobalUnlock},
        {"InitOnceBeginInitialize", shim_KERNEL32_InitOnceBeginInitialize},
        {"InitOnceComplete", shim_KERNEL32_InitOnceComplete},
        {"IntersectRect", shim_USER32_IntersectRect},
        {"IsClipboardFormatAvailable", shim_USER32_IsClipboardFormatAvailable},
        {"IsWindow", shim_USER32_IsWindow},
        {"IsWow64Process", shim_KERNEL32_IsWow64Process},
        {"LoadCursorW", shim_USER32_LoadCursorW},
        {"LoadLibraryA", shim_KERNEL32_LoadLibraryA},
        {"LoadLibraryExW", shim_KERNEL32_LoadLibraryExW},
        {"LoadLibraryW", shim_KERNEL32_LoadLibraryW},
        {"MonitorFromWindow", shim_USER32_MonitorFromWindow},
        {"MulDiv", shim_KERNEL32_MulDiv},
        {"OpenClipboard", shim_USER32_OpenClipboard},
        {"PeekMessageW", shim_USER32_PeekMessageW},
        {"PostMessageW", shim_USER32_PostMessageW},
        {"PostThreadMessageW", shim_USER32_PostThreadMessageW},
        {"PtInRect", shim_USER32_PtInRect},
        {"ReadConsoleW", shim_KERNEL32_ReadConsoleW},
        {"RegisterClassExW", shim_USER32_RegisterClassExW},
        {"RegisterClassW", shim_USER32_RegisterClassW},
        {"RegisterWindowMessageA", shim_USER32_RegisterWindowMessageA},
        {"ReleaseCapture", shim_USER32_ReleaseCapture},
        {"ReleaseDC", shim_USER32_ReleaseDC},
        {"ReleaseSemaphore", shim_KERNEL32_ReleaseSemaphore},
        {"RemoveVectoredExceptionHandler", shim_KERNEL32_RemoveVectoredExceptionHandler},
        {"RtlCaptureStackBackTrace", shim_KERNEL32_RtlCaptureStackBackTrace},
        {"RtlUnwindEx", shim_KERNEL32_RtlUnwindEx},
        {"SHGetFolderPathW", shim_SHELL32_SHGetFolderPathW},
        {"ScreenToClient", shim_USER32_ScreenToClient},
        {"SelectObject", shim_GDI32_SelectObject},
        {"SendMessageA", shim_USER32_SendMessageA},
        {"SendMessageW", shim_USER32_SendMessageW},
        {"SetActiveWindow", shim_USER32_SetActiveWindow},
        {"SetCapture", shim_USER32_SetCapture},
        {"SetClipboardData", shim_USER32_SetClipboardData},
        {"SetConsoleCtrlHandler", shim_KERNEL32_SetConsoleCtrlHandler},
        {"SetCursor", shim_USER32_SetCursor},
        {"SetCursorPos", shim_USER32_SetCursorPos},
        {"SetEnvironmentVariableA", shim_KERNEL32_SetEnvironmentVariableA},
        {"SetEnvironmentVariableW", shim_KERNEL32_SetEnvironmentVariableW},
        {"SetErrorMode", shim_KERNEL32_SetErrorMode},
        {"SetForegroundWindow", shim_USER32_SetForegroundWindow},
        {"SetLayeredWindowAttributes", shim_USER32_SetLayeredWindowAttributes},
        {"SetParent", shim_USER32_SetParent},
        {"SetStdHandle", shim_KERNEL32_SetStdHandle},
        {"SetThreadExecutionState", shim_KERNEL32_SetThreadExecutionState},
        {"SetWindowLongPtrW", shim_USER32_SetWindowLongPtrW},
        {"SetWindowLongW", shim_USER32_SetWindowLongW},
        {"SetWindowPos", shim_USER32_SetWindowPos},
        {"SetWindowRgn", shim_USER32_SetWindowRgn},
        {"SetWindowTextW", shim_USER32_SetWindowTextW},
        {"SetWindowsHookExW", shim_USER32_SetWindowsHookExW},
        {"ShowWindow", shim_USER32_ShowWindow},
        {"SubmitThreadpoolWork", shim_KERNEL32_SubmitThreadpoolWork},
        {"SystemParametersInfoA", shim_USER32_SystemParametersInfoA},
        {"SystemParametersInfoW", shim_USER32_SystemParametersInfoW},
        {"TerminateProcess", shim_KERNEL32_TerminateProcess},
        {"ToUnicode", shim_USER32_ToUnicode},
        {"TranslateMessage", shim_USER32_TranslateMessage},
        {"UnhookWindowsHookEx", shim_USER32_UnhookWindowsHookEx},
        {"WaitForSingleObjectEx", shim_KERNEL32_WaitForSingleObjectEx},
        {"WaitForThreadpoolWorkCallbacks", shim_KERNEL32_WaitForThreadpoolWorkCallbacks},
        {"WriteConsoleW", shim_KERNEL32_WriteConsoleW},
        // run 46149048002 新暴露：SDL 的 Windows 版本判定 + GDI 位图
        {"VerSetConditionMask", shim_KERNEL32_VerSetConditionMask},
        {"VerifyVersionInfoW", shim_KERNEL32_VerifyVersionInfoW},
        {"CreateBitmap", shim_GDI32_CreateBitmap},
        {"CreateCompatibleBitmap", shim_GDI32_CreateCompatibleBitmap},
        {"GetDIBits", shim_GDI32_GetDIBits},
        // WINMM 的定时器精度开关（run 46144294316 的 UNIMPL 表里 timeBeginPeriod 被调 1 次）
        {"timeBeginPeriod", shim_WINMM_timeBeginPeriod},
        {"timeEndPeriod", shim_WINMM_timeEndPeriod},
    };
    for (const auto& e : kApis)
        if (std::strcmp(e.name, name) == 0) return e.fn;
    return nullptr;
}

}  // namespace

// ---------------- 最后 8 个空桩（run 46192671016 的 UNIMPL API 清单）----------------
// 那轮 UNIMPL API distinct=8 total=22，全是窗口/COM 初始化里的：
//   USER32!RegisterClipboardFormatW 6、GetMenu 4、RegisterDeviceNotificationW 1
//   OLE32!RegisterDragDrop 3、RevokeDragDrop 2、CoCreateInstance 2、CoTaskMemFree 1
//   GDI32!GetICMProfileW 3
// 空桩一律返回 0，其中几个是**假成功**：CoCreateInstance 返回 S_OK 却没写 *ppv，
// 调用方会拿未初始化的接口指针去调方法。这里按 Windows 契约给诚实的答案。
void shim_USER32_GetMenu(X64Ctx* c) {
    // 我们的 CreateWindowExW 从不挂菜单；真 Windows 对无菜单窗口同样返回 NULL。
    mew_api_hit("GetMenu");
    ret0(c, 0);
}

void shim_USER32_RegisterClipboardFormatW(X64Ctx* c) {
    // 真实原子值恒 > 0xC000，且同一格式名多次注册必须返回同一个值。
    mew_api_hit("RegisterClipboardFormatW");
    static std::mutex mu;
    static std::unordered_map<std::string, uint64_t> fmt;
    std::string nm = arg0(c) ? guest_wstr(c, arg0(c)) : std::string();
    std::lock_guard<std::mutex> lk(mu);
    auto it = fmt.find(nm);
    if (it == fmt.end()) it = fmt.emplace(nm, 0xC100ull + fmt.size()).first;
    ret0(c, it->second);
}

void shim_USER32_RegisterDeviceNotificationW(X64Ctx* c) {
    // 只要一个稳定的伪句柄：调用方存起来、退出时 Unregister，不需要真的收通知。
    mew_api_hit("RegisterDeviceNotificationW");
    static uint64_t n = 0;
    const uint64_t h = 0x4E000000ull + (++n);
    static int lg = 0;
    if (lg++ < 4)
        std::fprintf(stderr, "[shim] RegisterDeviceNotificationW(flags=0x%x)=0x%llx caller=0x%llx\n",
                     (unsigned)arg2(c), (unsigned long long)h, (unsigned long long)cur_fn_va());
    ret0(c, h);
}

void shim_OLE32_RegisterDragDrop(X64Ctx* c) {
    // S_OK：接受 drop target 但不投递事件（headless 没有拖放源）。
    mew_api_hit("RegisterDragDrop");
    static int lg = 0;
    if (lg++ < 4)
        std::fprintf(stderr, "[shim] RegisterDragDrop(hwnd=0x%llx) -> S_OK\n",
                     (unsigned long long)arg0(c));
    ret0(c, 0);
}
void shim_OLE32_RevokeDragDrop(X64Ctx* c) { mew_api_hit("RevokeDragDrop"); ret0(c, 0); }

void shim_OLE32_CoTaskMemFree(X64Ctx* c) {
    mew_api_hit("CoTaskMemFree");
    const uint64_t p = arg0(c);
    if (p && g_guest_heap.owns(p)) g_guest_heap.free_block(p);
    ret0(c, 0);
}

void shim_OLE32_CoCreateInstance(X64Ctx* c) {
    // 我们没注册任何 COM 类 → 诚实返回 REGDB_E_CLASSNOTREG(0x80040154)，并把 *ppv 清 0。
    mew_api_hit("CoCreateInstance");
    const uint64_t ppv = arg4(c);   // 第 5 参：栈上
    if (ppv) mem_write<uint64_t>(c, ppv, 0);
    static int lg = 0;
    if (lg++ < 4)
        std::fprintf(stderr, "[shim] CoCreateInstance -> REGDB_E_CLASSNOTREG caller=0x%llx\n",
                     (unsigned long long)cur_fn_va());
    ret0(c, 0x80040154ull);
}

void shim_GDI32_GetICMProfileW(X64Ctx* c) {
    // 没有色彩管理配置文件：返回 FALSE，并把所需大小置 0。
    mew_api_hit("GetICMProfileW");
    if (arg1(c)) mem_write<uint32_t>(c, arg1(c), 0);
    ret0(c, 0);
}

// 运行时兜底桥：dispatch_indirect 遇到「未绑定的 IAT 槽」时，把槽里的
// IMAGE_IMPORT_BY_NAME 解成 API 名，再经这里直接执行对应垫片。
// 返回 1 表示已执行（调用方负责弹掉模拟返回地址），0 表示没有实现。
extern "C" int mew_call_api_by_name(const char* name, X64Ctx* ctx) {
    if (!name || !ctx) return 0;
    RecompFn fn = lookup_api(name);
    if (!fn) {
        const char* bang = std::strchr(name, '!');
        if (bang) fn = lookup_api(bang + 1);
    }
    if (!fn) return 0;
    fn(ctx);
    return 1;
}

// 合成地址反查表（0x5000000xx 是哪个 API）+ 追踪开关。
// 打开后，每一次经合成地址进入的垫片都会打印 (名称, rcx, rdx, r8 -> rax)。
std::unordered_map<uint64_t, std::string>& g_synth_names() {
    static std::unordered_map<uint64_t, std::string> m;
    return m;
}
bool& g_api_trace() { static bool on = false; return on; }

void mew_api_trace_impl(uint64_t va, X64Ctx* c, int post) {
    const std::string* nm = nullptr;
    auto& m = g_synth_names();
    auto it = m.find(va);
    if (it != m.end()) nm = &it->second;
    if (!nm) return;
    bool fls = nm->rfind("Fls", 0) == 0;
    if (!post) {
        if (!fls && !g_api_trace()) return;
        std::fprintf(stderr, "[api] -> %s(rcx=0x%llx rdx=0x%llx r8=0x%llx)\n",
                     nm->c_str(), (unsigned long long)c->rcx,
                     (unsigned long long)c->rdx, (unsigned long long)c->r8);
    } else {
        if (!fls && !g_api_trace()) return;
        std::fprintf(stderr, "[api] <- %s rax=0x%llx\n", nm->c_str(),
                     (unsigned long long)c->rax);
    }
}

struct ApiTraceInstaller {
    ApiTraceInstaller() { api_trace_hook() = &mew_api_trace_impl; }
};
ApiTraceInstaller g_api_trace_installer;

uint64_t shim_KERNEL32_LookupSynthetic(const char* name) {
    static std::unordered_map<std::string, uint64_t> cache;
    auto it = cache.find(name);
    if (it != cache.end()) return it->second;
    RecompFn fn = lookup_api(name);
    if (!fn) return 0;
    uint64_t va = 0x500000000ULL + 0x10 * (uint64_t)(cache.size() + 1);
    register_recomp_fn(va, fn);
    cache[name] = va;
    g_synth_names()[va] = name;
    return va;
}

void shim_KERNEL32_LoadLibraryW(X64Ctx* c) {
    std::fprintf(stderr, "[shim] LoadLibraryW(\"%s\") -> fake module\n", guest_wstr(c, arg0(c)).c_str());
    ret0(c, fake_module_handle());
}
void shim_KERNEL32_LoadLibraryA(X64Ctx* c) {
    const char* p = (const char*)guest_ptr_from_ctx(c, arg0(c));
    std::fprintf(stderr, "[shim] LoadLibraryA(\"%s\") -> fake module\n", p ? p : "");
    ret0(c, fake_module_handle());
}
void shim_KERNEL32_LoadLibraryExW(X64Ctx* c) {
    std::fprintf(stderr, "[shim] LoadLibraryExW(\"%s\") -> fake module\n", guest_wstr(c, arg0(c)).c_str());
    ret0(c, fake_module_handle());
}
void shim_KERNEL32_GetProcAddress(X64Ctx* c) {
    // 注意：GetProcAddress 第二个参数是窄字符 LPCSTR
    std::string name;
    if (arg1(c) && guest_mapped(arg1(c), 1)) {
        const char* p = (const char*)guest_ptr_from_ctx(c, arg1(c));
        name = p;
    }
    uint64_t va = shim_KERNEL32_LookupSynthetic(name.c_str());
    std::fprintf(stderr, "[shim] GetProcAddress(\"%s\") -> 0x%llx%s\n", name.c_str(),
                 (unsigned long long)va, va ? "" : " (unmapped)");
    ret0(c, va);
}
void shim_KERNEL32_FreeLibrary(X64Ctx* c) { ret0(c, 1); }

// ---------------- FLs(纤程局部存储) / 异常上下文 / 其它启动 API ----------------
void shim_KERNEL32_FlsAlloc(X64Ctx* c) {
    std::lock_guard<std::mutex> lk(g_tls_mu);
    for (int i = 1; i < 1024; ++i) if (!g_tls_used[i]) {   // 从 1 起：0 留给"未分配"
        g_tls_used[i] = true;
        std::fprintf(stderr, "[shim] FlsAlloc()=%d caller=0x%llx\n", i, (unsigned long long)cur_fn_va());
        ret0(c, i);
        return;
    }
    std::fprintf(stderr, "[shim] FlsAlloc()=FLS_OUT_OF_INDEXES\n");
    ret0(c, (uint64_t)-1);
}
void shim_KERNEL32_FlsFree(X64Ctx* c) {
    uint32_t i = (uint32_t)arg0(c);
    static int logged = 0;
    if (logged++ < 30)
        std::fprintf(stderr, "[shim] FlsFree(%u) caller=0x%llx\n", i, (unsigned long long)cur_fn_va());
    if (i < 1024) g_tls_used[i] = false;
    ret0(c, 1);
}
void shim_KERNEL32_FlsGetValue(X64Ctx* c) {
    uint32_t i = (uint32_t)arg0(c);
    uint64_t v = (i < 1024) ? g_tls[i] : 0;
    static int logged = 0;
    if (logged++ < 10) std::fprintf(stderr, "[shim] FlsGetValue(%u)=0x%llx\n", i, (unsigned long long)v);
    ret0(c, v);
}
void shim_KERNEL32_FlsSetValue(X64Ctx* c) {
    uint32_t i = (uint32_t)arg0(c);
    static int logged = 0;
    // \uff0841M \u8fdb + 41M \u51fa\uff0c\u6bcf\u79d2\u7ea6 6.8 \u4e07\u6b21 API\uff09\uff0c\u628a\u5224\u8bfb\u5168\u6df9\u4e86\u3002
    // 只有显式打开 MEW_API_TRACE_ALL=1 才逐 API 打印。
    // run 46169415454 的证据：这里原来无条件置 true，CRT 一调 FlsSetValue 就永久打开，
    // 600 秒写出 5.04 GB / 82,023,955 行（41M 进 + 41M 出，每秒约 6.8 万次 API），把判读全淹了。
    static const bool api_trace_all = []() {
        const char* e = std::getenv("MEW_API_TRACE_ALL");
        return e && e[0] == '1';
    }();
    if (api_trace_all) g_api_trace() = true;
    if (i < 1024) g_tls[i] = arg1(c);
    ret0(c, 1);
}

void shim_KERNEL32_RtlCaptureContext(X64Ctx* c) {
    uint64_t dst = arg0(c);
    if (!dst) { ret0(c, 0); return; }
    std::memset(reinterpret_cast<void*>(uintptr_t(dst)), 0, seh::kContextSize);
    seh::Ctx64 w;
    seh::ctx_to_win(c, &w);
    w.Rip = 0;
    std::memcpy(&w.Rip, reinterpret_cast<const void*>(uintptr_t(c->rsp)), 8);  // 返回地址
    w.Rsp = c->rsp + 8;
    std::memcpy(reinterpret_cast<void*>(uintptr_t(dst)), &w, sizeof(w));
    ret0(c, 0);
}

void shim_KERNEL32_RtlLookupFunctionEntry(X64Ctx* c) {
    seh::ensure_ready();
    uint64_t pc = arg0(c);
    seh::FuncEntry fe;
    if (!seh::lookup_function_entry(pc, &fe)) { ret0(c, 0); return; }
    if (arg1(c)) std::memcpy(reinterpret_cast<void*>(uintptr_t(arg1(c))), &seh::image().base, 8);
    ret0(c, fe.entry_va);
}

void shim_KERNEL32_RtlVirtualUnwind(X64Ctx* c) {
    // (HandlerType, ImageBase, ControlPc, FunctionEntry, ContextRecord, HandlerData)
    const uint64_t control_pc = arg2(c);
    const uint64_t context_va = arg4(c);
    const uint64_t handler_data = arg5(c);
    seh::ensure_ready();
    if (!context_va) { ret0(c, 0); return; }
    seh::Ctx64 w;
    std::memcpy(&w, reinterpret_cast<const void*>(uintptr_t(context_va)), sizeof(w));
    uint64_t handler = 0, estab = 0;
    seh::virtual_unwind(control_pc, &w, &handler, &estab, false);
    std::memcpy(reinterpret_cast<void*>(uintptr_t(context_va)), &w, sizeof(w));
    if (handler_data) std::memcpy(reinterpret_cast<void*>(uintptr_t(handler_data)), &estab, 8);
    ret0(c, handler);
}

void shim_KERNEL32_RtlUnwindEx(X64Ctx* c) {
    // (TargetFrame, TargetIp, ExceptionRecord, ReturnValue, ContextRecord, HistoryTable)
    const uint64_t target_frame = arg0(c);
    const uint64_t target_ip = arg1(c);
    std::fprintf(stderr, "[shim] RtlUnwindEx(frame=0x%llx ip=0x%llx)\n",
                 (unsigned long long)target_frame, (unsigned long long)target_ip);
    if (target_ip && seh::seh_dispatch_enabled()) {
        // 和 RtlUnwind 一样要跑第二阶段：MSVC 的 C++ EH（__CxxFrameHandler3）
        // 多半走的是 RtlUnwindEx 而不是 RtlUnwind，这里不接就等于 __finally 依旧不跑。
        const uint64_t rec = arg2(c) ? arg2(c) : seh::last_record_va();
        // v90：用 unwind 之后的寄存器状态（Rbp/Rbx/R12–R15）resume，
        // 只有 phase2 失败时才退回「异常现场 + 只改 Rsp」的旧行为。
        seh::Ctx64 w{};
        if (!seh::unwind_phase2(c, target_frame, target_ip, rec, &w)) {
            seh::ctx_to_win(c, &w);
        }
        w.Rsp = target_frame;          // 语义：unwind 到 target_frame 后 Rsp 就是它
        w.Rax = arg3(c);
        seh::resume_at(target_ip, w);
    }
    ret0(c, 0);
}
void shim_KERNEL32_RtlPcToFileHeader(X64Ctx* c) { ret0(c, 0x140000000ULL); }
void shim_KERNEL32_TerminateProcess(X64Ctx* c) {
    std::fprintf(stderr, "[shim] TerminateProcess(code=%u)\n", (unsigned)arg1(c));
    std::exit((int)arg1(c));
}
void shim_KERNEL32_GetModuleFileNameA(X64Ctx* c) { ret0(c, 0); }
void shim_KERNEL32_VirtualQuery(X64Ctx* c) { ret0(c, 0); }
void shim_KERNEL32_GetProcessTimes(X64Ctx* c) { ret0(c, 1); }
void shim_KERNEL32_QueryFullProcessImageNameW(X64Ctx* c) { ret0(c, 0); }
void shim_KERNEL32_GetFileInformationByHandle(X64Ctx* c) { ret0(c, 1); }
void shim_KERNEL32_DeviceIoControl(X64Ctx* c) { ret0(c, 0); }
void shim_KERNEL32_GetVolumeInformationW(X64Ctx* c) { ret0(c, 0); }
void shim_KERNEL32_GetDriveTypeW(X64Ctx* c) { ret0(c, 2); }

// ---------------- CRT P0：必须返回有效值的 9 个 API ----------------
namespace {
uint64_t g_cmdline_a = 0;
uint64_t g_cmdline_w = 0;
uint64_t g_env_w = 0;
}

void shim_KERNEL32_GetCommandLineA(X64Ctx* c) {
    if (!g_cmdline_a) {
        g_cmdline_a = guest_alloc(c, 64);
        std::memcpy(guest_ptr_from_ctx(c, g_cmdline_a), "Mewgenics.exe", 14);
    }
    ret0(c, g_cmdline_a);
}

void shim_KERNEL32_GetCommandLineW(X64Ctx* c) {
    if (!g_cmdline_w) {
        g_cmdline_w = guest_alloc(c, 128);
        uint16_t* p = (uint16_t*)guest_ptr_from_ctx(c, g_cmdline_w);
        const char* s = "Mewgenics.exe";
        size_t i = 0;
        for (; s[i]; ++i) p[i] = (uint16_t)s[i];
        p[i] = 0;
    }
    ret0(c, g_cmdline_w);
}

// CommandLineToArgvW(lpCmdLine, pNumArgs) —— 之前是 UNIMPL（返回 0）。
// 这个 API 由 shell32 导出，但我们的垫片表只按函数名索引，所以放这里即可。
// 它的返回是**宽字符指针数组**，调用方一般拿着 argv[0] 当 exe 路径用；
// 返回 0 的话上层可能直接解引用空指针，或者把命令行解析成 0 个参数。
// 这里和 GetCommandLineW 保持同一口径：1 个参数，argv[0] = "Mewgenics.exe"。
void shim_SHELL32_CommandLineToArgvW(X64Ctx* c) {
    uint64_t nargs_out = arg1(c);
    uint64_t wbuf = guest_alloc(c, 64);
    if (!wbuf) { if (nargs_out) mem_write<int32_t>(c, nargs_out, 0); ret0(c, 0); return; }
    {
        uint16_t* p = (uint16_t*)guest_ptr_from_ctx(c, wbuf);
        const char* s = "Mewgenics.exe";
        size_t i = 0;
        for (; s[i]; ++i) p[i] = (uint16_t)s[i];
        p[i] = 0;
    }
    uint64_t argv = guest_alloc(c, 16);
    if (!argv) { if (nargs_out) mem_write<int32_t>(c, nargs_out, 0); ret0(c, 0); return; }
    mem_write<uint64_t>(c, argv, wbuf);
    mem_write<uint64_t>(c, argv + 8, 0);
    if (nargs_out) mem_write<int32_t>(c, nargs_out, 1);
    std::fprintf(stderr, "[shim] CommandLineToArgvW -> 1 arg (argv=0x%llx)\n",
                 (unsigned long long)argv);
    ret0(c, argv);
}

void shim_KERNEL32_GetEnvironmentStringsW(X64Ctx* c) {
    if (!g_env_w) {
        // 命中 MEW_PASS_ENV 前缀的宿主变量也拼进来（默认不拼，与旧版一致）
        std::string blob = "PATH=C:\\";
        blob.push_back('\0');
        extern char** environ;
        int injected = 0;
        for (char** e = environ; e && *e; ++e)
            if (env_passthrough(*e)) { blob += *e; blob.push_back('\0'); ++injected; }
        blob.push_back('\0');
        const size_t units = blob.size();
        const size_t bytes = units * 2 < 256 ? 256 : units * 2;
        // 一行日志：到底把几个宿主变量交出去了。dummy 视频轮的对照能否成立全看这个数——
        // 如果是 0，说明 SDL_VIDEODRIVER=dummy 根本没进 guest，那一轮的 video 对照无效。
        std::fprintf(stderr, "[shim] GetEnvironmentStringsW -> %zu 字符 / 透传 %d 个宿主变量\n",
                     units, injected);
        g_env_w = guest_alloc(c, bytes);
        uint16_t* p = (uint16_t*)guest_ptr_from_ctx(c, g_env_w);
        std::memset(p, 0, bytes);
        for (size_t i = 0; i < units; ++i) p[i] = (uint16_t)(unsigned char)blob[i];
    }
    ret0(c, g_env_w);
}

void shim_KERNEL32_GetStartupInfoW(X64Ctx* c) {
    MEW_TRACE_API(c, "KERNEL32!GetStartupInfoW");
    if (arg0(c)) {
        uint8_t* p = (uint8_t*)guest_ptr_from_ctx(c, arg0(c));
        std::memset(p, 0, 104);
        *(uint32_t*)(p + 0) = 104;  // cb = sizeof(STARTUPINFOW)
    }
    ret0(c, 0);
}

void shim_KERNEL32_EncodePointer(X64Ctx* c) { ret0(c, arg0(c)); }
void shim_KERNEL32_DecodePointer(X64Ctx* c) { ret0(c, arg0(c)); }
void shim_KERNEL32_EncodeSystemPointer(X64Ctx* c) { ret0(c, arg0(c)); }
void shim_KERNEL32_DecodeSystemPointer(X64Ctx* c) { ret0(c, arg0(c)); }

void shim_KERNEL32_AppPolicyGetProcessTerminationMethod(X64Ctx* c) {
    if (arg1(c)) mem_write<uint32_t>(c, arg1(c), 0);  // 0 = ExitProcess
    ret0(c, 0);  // ERROR_SUCCESS
}

void shim_KERNEL32_IsProcessorFeaturePresent(X64Ctx* c) {
    uint32_t f = (uint32_t)arg0(c);
    // 6=SSE, 10=SSE2, 23=FASTFAIL ; 这些必须为 1 否则 CRT 直接 __fastfail
    if (f == 6 || f == 10 || f == 23 || f == 12 || f == 13) { ret0(c, 1); return; }
    ret0(c, 0);
}

void shim_KERNEL32_GetStdHandle(X64Ctx* c) {
    uint32_t n = (uint32_t)arg0(c);
    // 观测：CRT 初始化 stdio 时问的是哪个标准句柄、我们回了什么、谁在问。
    static int gsh_traced = 0;
    if (gsh_traced++ < 6)
        std::fprintf(stderr, "[std] GetStdHandle(%d) caller=0x%llx\n",
                     (int)n, (unsigned long long)cur_fn_va());
    // guest 的 stdout/stderr 以前只返回一个数字句柄、却没进句柄表，于是
    // WriteFile(0x1002,…) 查不到 FILE*，内容被**静默丢弃**。run 46155264395 里
    // SDL 自己的报错和游戏自己的日志就是这么消失的（runner.err 只有我们 fprintf 的行）。
    // 现在把三个标准句柄真正绑到宿主 std stream，guest 的 printf/stderr 直接落进 runner.err，
    // 这是我们第一次能看见 guest 自己说的话（SDL_LOGGING / 引擎日志都走这条路）。
    if (n == (uint32_t)-10) { HandleTable::instance().set(0x1000, stdin);  handle_table_bump(); ret0(c, 0x1000); return; }
    if (n == (uint32_t)-11) { HandleTable::instance().set(0x1001, stdout); handle_table_bump(); ret0(c, 0x1001); return; }
    if (n == (uint32_t)-12) { HandleTable::instance().set(0x1002, stderr); handle_table_bump(); ret0(c, 0x1002); return; }
    ret0(c, (uint64_t)-1);
}

void shim_KERNEL32_GetFileType(X64Ctx* c) { mew_api_hit("GetFileType");
    const uint64_t h = arg0(c);
    if (h == 0x1000 || h == 0x1001 || h == 0x1002) { ret0(c, 2); return; }  // FILE_TYPE_CHAR
    // **以前这里一律返回 0（FILE_TYPE_UNKNOWN），这是「gpak 打开了却一次没读」的根因。**
    // 手解 fn 0x140d77dd4（日志里 CreateFileW 的 caller）：
    //   call [CreateFileW] -> cmp rax,-1 -> jne 成功
    //   成功后 mov rcx,r13; call [GetFileType]; test eax,eax; jne 继续
    //   eax==0 的分支：GetLastError -> and byte [描述符表项+0x38],0xfe（清有效位）
    //                  -> call [CloseHandle]（句柄当场关掉）
    // 这正是 MSVC CRT `_open` 的描述符注册：类型未知一律当「打不开」。所以 CreateFileW
    // 成功、_open 失败、后续一次 ReadFile 都不会有。Windows 对磁盘文件返回
    // FILE_TYPE_DISK(1)，这里照做；句柄表里查不到才仍返回 0。
    uint64_t t = 0;
    if (file_from_handle(h)) t = 1;
    if (is_gpak_handle(h)) {
        static int g_gpak_ft = 0;
        if (g_gpak_ft++ < 50)
            std::fprintf(stderr, "[gpak-io] GetFileType h=0x%llx -> %llu caller=0x%llx\n",
                         (unsigned long long)h, (unsigned long long)t,
                         (unsigned long long)cur_fn_va());
    }
    ret0(c, t);
}

// ---------------- 归属补充 ----------------
void shim_KERNEL32_GetModuleHandleExW(X64Ctx* c) {
    if (arg2(c)) mem_write<uint64_t>(c, arg2(c), 0x140000000ULL);
    ret0(c, 1);
}
void shim_KERNEL32_GetModuleHandleExA(X64Ctx* c) {
    if (arg2(c)) mem_write<uint64_t>(c, arg2(c), 0x140000000ULL);
    ret0(c, 1);
}

// ---------------- 被误删的强定义（补回，避免弱占位顶替） ----------------
void shim_KERNEL32_ExitProcess(X64Ctx* c) {
    // 谁在叫进程退出必须打出来：worker 线程正常结束也会绕到这里（CRT exit(0)），
    // 而我们的 _exit 会把整个进程收掉。caller 配上 tools/sym_full.tsv 就能直接点名。
    std::fprintf(stderr, "[shim] ExitProcess(%u) caller=0x%llx worker=%d\n",
                 (unsigned) arg0(c), (unsigned long long)cur_fn_va(),
                 (real_threads() && is_guest_worker_thread()) ? 1 : 0);
    std::fflush(stderr);
    call_trace().dump("ExitProcess");
    // 真线程下不能用 std::exit：它会去析构静态对象（计数表/互斥量），
    // 而 worker 线程此刻还在调 WakeAllConditionVariable -> mew_api_hit，
    // 于是崩在 std::map 插入里（run 46068371903：
    // [CRASH] signal=11 fault=0x0，栈 _Rb_tree_decrement <- std::map::operator[] <- mew_api_hit）。
    // 正确收尾：① 先关计数闸门，worker 之后直接返回不再插入；
    //           ② 等一小会让已经在锁里的插入跑完；
    //           ③ 把 UNIMPL / API 两张表打出来（这是整轮唯一的出口，不能丢）；
    //           ④ _exit 直接终止宿主进程，绕开所有静态析构。
    mew_api_counting().store(false, std::memory_order_relaxed);
    usleep(50000);
    std::fprintf(stderr, "[wr] totals stdout=%llu stderr=%llu file=%llu nofile=%llu\n",
                 (unsigned long long)g_wr_stdout, (unsigned long long)g_wr_stderr,
                 (unsigned long long)g_wr_file, (unsigned long long)g_wr_nofile);
    std::fflush(stderr);
    std::fprintf(stderr, "[glmiss] total_distinct=%zu (明细最多只打前 400 条)\n", glmiss_count());
    std::fprintf(stderr, "[valloc-stat] calls=%llu bytes=%llu hinted=%llu big=%llu\n",
                 (unsigned long long)__atomic_load_n(&g_valloc_calls, __ATOMIC_RELAXED),
                 (unsigned long long)__atomic_load_n(&g_valloc_bytes, __ATOMIC_RELAXED),
                 (unsigned long long)__atomic_load_n(&g_valloc_hinted, __ATOMIC_RELAXED),
                 (unsigned long long)__atomic_load_n(&g_valloc_big, __ATOMIC_RELAXED));
    std::fflush(stderr);
    mew_gpak_ring_dump_ex("exitprocess", 1);   // v108：退出前摊开最后 200 次 gpak 读
    mew_unimpl_dump("exitprocess");
    std::fflush(stderr);
    _exit((int)(uint32_t)arg0(c));
}

void shim_KERNEL32_InitializeCriticalSectionAndSpinCount(X64Ctx* c) {
    pthread_mutex_t* m = new pthread_mutex_t;
    pthread_mutex_init(m, nullptr);
    if (arg0(c)) mem_write<uint64_t>(c, arg0(c), (uint64_t)((int64_t)(uintptr_t)m - c->mem_bias));
    ret0(c, 1);
}

// ---- P0-B：MSVC C++ 异常飞行记录器 --------------------------------------
// 0xE06D7363 = MSVC C++ 异常。RaiseException 的参数里已经带了
// magic / pExceptionObject / pThrowInfo / ImageBase，但旧日志只打了三个裸指针，
// 看不出「抛的是哪个类、what() 是什么」，5 次异常里哪一次打死 main 就无从判断。
// 这里按 x64 RTTI 布局把类型名和 what() 解出来（结构见 MSVC CRT 的 ThrowInfo）。
namespace {
struct MsvcThrowInfo {
    uint32_t attributes, pmfnUnwind, pForwardCompat, pCatchableTypeArray;
};
struct MsvcCatchableTypeArray { int32_t n; uint32_t rva[1]; };
struct MsvcCatchableType {
    uint32_t properties, pType;
    int32_t mdisp, pdisp, vdisp, sizeOrOffset;
    uint32_t copyFunction;
};

std::string read_cstr(X64Ctx* c, uint64_t va, size_t cap = 96) {
    std::string out;
    if (!va || !guest_mapped(va, 1)) return out;
    const char* p = (const char*)guest_ptr_from_ctx(c, va);
    for (size_t i = 0; i < cap && p && p[i]; ++i) out.push_back(p[i]);
    return out;
}

void dump_cxx_throw(X64Ctx* c, const uint64_t* p, uint32_t n) {
    static int logged = 0;
    if (logged++ >= 8) return;
    const uint64_t obj = p[1], ti = p[2];
    const uint64_t base = (n >= 4 && p[3]) ? p[3] : 0;
    std::string type = "<unknown>";
    if (guest_mapped(ti, sizeof(MsvcThrowInfo))) {
        const MsvcThrowInfo* ti_p = (const MsvcThrowInfo*)guest_ptr_from_ctx(c, ti);
        const uint64_t cta_va = base + ti_p->pCatchableTypeArray;
        if (guest_mapped(cta_va, sizeof(MsvcCatchableTypeArray))) {
            const MsvcCatchableTypeArray* cta = (const MsvcCatchableTypeArray*)guest_ptr_from_ctx(c, cta_va);
            if (cta->n > 0) {
                const uint64_t ct_va = base + cta->rva[0];
                if (guest_mapped(ct_va, sizeof(MsvcCatchableType))) {
                    const MsvcCatchableType* ct = (const MsvcCatchableType*)guest_ptr_from_ctx(c, ct_va);
                    const uint64_t td_va = base + ct->pType;
                    // TypeDescriptor: 前 16 字节两个指针，随后是修饰名
                    if (guest_mapped(td_va + 16, 1)) {
                        std::string nm = read_cstr(c, td_va + 16);
                        if (!nm.empty()) type = nm;
                    }
                }
            }
        }
    }
    std::string what;
    if (guest_mapped(obj + 8, 8)) {
        const uint64_t w = mem_read<uint64_t>(c, obj + 8);   // std::exception::_What
        what = read_cstr(c, w, 120);
    }
    std::fprintf(stderr, "[cxx-eh] #%d type=%s what=\"%.120s\" obj=0x%llx ti=0x%llx base=0x%llx\n",
                 logged, type.c_str(), what.empty() ? "<n/a>" : what.c_str(),
                 (unsigned long long)obj, (unsigned long long)ti, (unsigned long long)base);
}
}  // namespace

void shim_KERNEL32_RaiseException(X64Ctx* c) {
    // RaiseException(Code, Flags, NumberParameters, lpExceptionInformation)
    const uint32_t code = (uint32_t)arg0(c);
    const uint32_t flags = (uint32_t)arg1(c);
    const uint32_t nparams = (uint32_t)arg2(c);
    {
        const uint64_t p0 = arg3(c) ? *reinterpret_cast<const uint64_t*>((uintptr_t)arg3(c)) : 0;
        const uint64_t p1 = arg3(c) ? *reinterpret_cast<const uint64_t*>((uintptr_t)arg3(c) + 8) : 0;
        const uint64_t p2 = arg3(c) ? *reinterpret_cast<const uint64_t*>((uintptr_t)arg3(c) + 16) : 0;
        std::fprintf(stderr, "[shim]   params=%u [0]=0x%llx [1]=0x%llx [2]=0x%llx\n",
                     nparams, (unsigned long long)p0, (unsigned long long)p1, (unsigned long long)p2);
    }
    std::fprintf(stderr, "[shim] RaiseException(code=0x%x, flags=0x%x, n=%u)\n",
                 code, flags, nparams);
    if (code == 0xE06D7363u && nparams >= 3 && arg3(c))
        dump_cxx_throw(c, reinterpret_cast<const uint64_t*>((uintptr_t)arg3(c)), nparams);
    // C++ EH 依赖真正的两阶段派发：先走 .pdata 链条问 personality routine。
    // MEW_SEH_DISPATCH=1 时才真的调用 handler；否则只打印帧链（观测模式）。
    const uint64_t* params = nullptr;
    if (arg3(c)) params = reinterpret_cast<const uint64_t*>((uintptr_t)arg3(c));
    if (seh::raise_exception_dispatch(c, code, flags, nparams, params)) return;  // 已接管
    ret0(c, 0);
}

void shim_KERNEL32_RtlUnwind(X64Ctx* c) {
    // RtlUnwind(TargetFrame, TargetIp, ExceptionRecord, ReturnValue)
    const uint64_t target_frame = arg0(c);
    const uint64_t target_ip = arg1(c);
    std::fprintf(stderr, "[shim] RtlUnwind(frame=0x%llx ip=0x%llx)\n",
                 (unsigned long long)target_frame, (unsigned long long)target_ip);
    if (target_ip && seh::seh_dispatch_enabled()) {
        // 第二阶段：从当前帧一路 unwind 到 target_frame，沿途把 __finally 跑掉。
        // arg2 是 EXCEPTION_RECORD，MSVC 常传 NULL —— 那就用最近一次 raise 的那份。
        const uint64_t rec = arg2(c) ? arg2(c) : seh::last_record_va();
        // v90：同 RtlUnwindEx，用 unwind 之后的寄存器状态 resume。
        seh::Ctx64 w{};
        if (!seh::unwind_phase2(c, target_frame, target_ip, rec, &w)) {
            seh::ctx_to_win(c, &w);
        }
        w.Rsp = target_frame;
        // v90 附带修：原代码 ret0(c, arg3(c)) 改的是 c->rax，而 w 在此之前
        // 已经 ctx_to_win 拷贝完了，ReturnValue 实际没进 w。RtlUnwindEx 那边
        // 本来就写了 w.Rax = arg3(c)，普通版本漏了，这里补齐。
        w.Rax = arg3(c);
        ret0(c, arg3(c));
        seh::resume_at(target_ip, w);
    }
    ret0(c, 0);
}

void shim_KERNEL32_WideCharToMultiByte(X64Ctx* c) {
    // (CodePage, dwFlags, lpWideCharStr, cchWideChar,
    //  lpMultiByteStr, cbMultiByte, lpDefaultChar, lpUsedDefaultChar)
    // 旧实现只返回 len+1、从不住缓冲区，真正拿它填路径的调用方会读到空串（P2-5）。
    const uint32_t cp   = (uint32_t)arg0(c);
    const uint64_t src  = arg2(c);
    const int      in_cch = (int)arg3(c);
    const uint64_t dst  = arg4(c);
    const int      cb   = (int)arg5(c);
    if (arg7(c)) mem_write<int32_t>(c, arg7(c), 0);   // lpUsedDefaultChar = FALSE
    if (!src) { ret0(c, 0); return; }

    const bool nul_term = in_cch < 0;
    size_t units = 0;
    if (nul_term) {
        const uint16_t* p = (const uint16_t*)guest_ptr_from_ctx(c, src);
        while (p && p[units]) ++units;
        ++units;                                      // 长度含结尾 NUL
    } else {
        units = (size_t)in_cch;
    }
    // 注意：这里恒按 UTF-8 输出。游戏内路径/设置全是 ASCII，CP_ACP 与 UTF-8 同结果；
    // 若将来出现非 ASCII 的 ANSI 调用，日志里会看到 cp 与长度，再按代码页分支。
    std::string s = utf16_to_utf8((const uint16_t*)guest_ptr_from_ctx(c, src), units);
    if (nul_term) s.push_back('\0');
    const int need = (int)s.size();
    static int logged = 0;
    if (logged++ < 10)
        std::fprintf(stderr, "[shim] WideCharToMultiByte(cp=%u, cch=%d, cb=%d) = %d caller=0x%llx\n",
                     cp, in_cch, cb, need, (unsigned long long)cur_fn_va());
    if (!dst || cb == 0) { ret0(c, (uint64_t)need); return; }   // 只问所需长度
    if (need <= cb) {
        std::memcpy(guest_ptr_from_ctx(c, dst), s.data(), (size_t)need);
        ret0(c, (uint64_t)need);
    } else {
        std::memcpy(guest_ptr_from_ctx(c, dst), s.data(), (size_t)cb);  // 满额拷贝后按失败返回
        ret0(c, 0);
    }
}

// ---------------- steam_api64（游戏静态导入，见 run 45991101871 的 UNIMPL API 表）--------
// 这三个名字在 import 表里是 **静态**导入（不是 LoadLibrary 动态取），所以自动生成的
// 弱占位会把它们打成 UNIMPL_API 然后返回 0。返回 0 恰好是「没有 Steam」的正确语义，
// 但我们需要**明确**写出来，理由有两条：
//   1) `SteamAPI_RestartAppIfNecessary` 返回 0 是「别重启进程」，绝不能被后来的改动
//      改成别的值（真机上这条一旦非 0，游戏会直接退出）；
//   2) 后面要接离线模式时，只有强符号能覆盖 `shims_auto.cpp` 的弱占位。
// 现阶段刻意保持「没有 Steam」：`SteamInternal_ContextInit` 返回 0，调用方必须自己判空
// （0x1409b5380 里那次调用已经确认会走 target=0 的降级路径，不会崩）。
void shim_STEAM_API64_SteamAPI_RestartAppIfNecessary(X64Ctx* c) {
    static int logged = 0;
    if (logged++ < 3) std::fprintf(stderr, "[shim] SteamAPI_RestartAppIfNecessary -> 0（不重启）\n");
    ret0(c, 0);
}
void shim_STEAM_API64_SteamInternal_SteamAPI_Init(X64Ctx* c) {
    static int logged = 0;
    if (logged++ < 3) std::fprintf(stderr, "[shim] SteamInternal_SteamAPI_Init -> 0（没有 Steam）\n");
    ret0(c, 0);
}
// 真实 steam_api64 里 SteamInternal_ContextInit(&data) 返回一个**上下文对象**，而调用方
// （0x1409b5380，就是 step 25 探针直接调的那个「gpak loader」入口）紧接着四条指令、不判空：
//   0x1409b541e  call [steam_api64!SteamInternal_ContextInit]
//   0x1409b5424  mov  rcx,[rax]      ← rax=0 时读 0x0（size=8），就是它
//   0x1409b5427  mov  rax,[rcx]
//   0x1409b542e  call [rax+0x10]     ← 虚拟方法
// run 46146544153（MEW_SAFE_MEM_ABORT=1）的第一现场逐字对上：
//   [SAFE-ABORT] unmapped read addr=0x0 size=8 in_fn=0x1409b5380 pc=0x1409b540a
//   runner rc=86，日志断在 4,305 行（对比不带 ABORT 的 11,320 行）
// 以前这里返回 0 是「调用方必须自己判空」的假设，实测不成立 —— 它不判。
// 所以造一条三级假链，让这个虚拟调用落到一个返回 0 的空桩上：
//   ctx[0] = iface → iface[0] = vtable → vtable[0x00..0x38] = 空桩
// 这个虚拟方法在 0x1409b542e 被调用，紧接着 0x1409b5431 就是 `mov rdx,[rax]` ——
// 返回值必须是一个**可读的 guest 指针**。空桩返回 0 只能把第一现场往后挪 3 条指令
// （`addr=0x0 size=8` 换个 in_fn 再来一次），所以这里返回一块零页。
static uint64_t& mew_steam_ret_block() { static uint64_t v = 0; return v; }
static void mew_steam_ctx_noop(X64Ctx* c) {
    uint64_t& blk = mew_steam_ret_block();
    if (!blk) {
        blk = g_guest_heap.alloc(0x100, true);
        if (!blk) { ret0(c, 0); return; }
    }
    ret0(c, blk);
}

void shim_STEAM_API64_SteamInternal_ContextInit(X64Ctx* c) { mew_api_hit("SteamInternal_ContextInit");
    static uint64_t fake_ctx = 0;
    if (!fake_ctx) {
        const uint64_t base = g_guest_heap.alloc(0x200, true);
        if (!base) { ret0(c, 0); return; }
        const uint64_t kStubVa = 0x50000F000ULL;   // 落在 0x500000000..0x5000FFFFF 的垫片区
        register_recomp_fn(kStubVa, mew_steam_ctx_noop);
        const uint64_t iface = base + 0x80;
        const uint64_t vtbl  = base + 0x100;
        mem_write<uint64_t>(c, base,  iface);      // [ctx]   = iface
        mem_write<uint64_t>(c, iface, vtbl);       // [iface] = vtable
        for (int off = 0x00; off <= 0x38; off += 8) mem_write<uint64_t>(c, vtbl + (uint64_t)off, kStubVa);
        fake_ctx = base;
        std::fprintf(stderr, "[shim] SteamInternal_ContextInit -> 假上下文 0x%llx（vtable 空桩 0x%llx）\n",
                     (unsigned long long)base, (unsigned long long)kStubVa);
    }
    ret0(c, fake_ctx);
}

// ---------------- GDI32 字体/文本度量（游戏 UI 布局用，不需要真渲染）----------------
// run 46005752715 第一次跑到这里（[UNIMPL API] GDI32!CreateCompatibleDC / CreateFontIndirectW /
// SelectObject / GetDeviceCaps / GetTextMetricsW / GetTextExtentPoint32A / DeleteDC）。
// 这条链是「建内存 DC → 建字体 → 选入 → 取文本度量/尺寸」的纯布局代码，不涉及像素输出，
// 所以给合理的假值就够：句柄用固定的非空假值，度量按 96 DPI、19px 行高的等宽近似。
namespace {
constexpr uint64_t kFakeDC = 0x7FFE0001E000ULL;
constexpr uint64_t kFakeFont = 0x7FFE0002F000ULL;
inline void put_i32(X64Ctx* c, uint64_t addr, int32_t v) { std::memcpy(guest_ptr_from_ctx(c, addr), &v, 4); }
}  // namespace

// run 46070229625 的 UNIMPL API TABLE 里，真线程轮唯一被调到的图形相关缺项就是
// GDI32!CreateDCW（1 次，返回 0）。initGraphics 在建 GL 上下文之前要先拿设备 DC，
// 拿不到就等于图形初始化第一步就失败——而 appmain 的返回值正是 3。
// 这里返回一个假 HDC（和 kFakeHdc 一致），让 GetDeviceCaps / wgl 那条链能继续走。
void shim_GDI32_CreateDCW(X64Ctx* c) {
    mew_api_hit("CreateDCW");
    std::fprintf(stderr, "[shim] CreateDCW(...) -> fake hdc=0x%llx caller=0x%llx\n",
                 (unsigned long long)kFakeHdc, (unsigned long long)cur_fn_va());
    ret0(c, kFakeHdc);
}
void shim_GDI32_CreateDCA(X64Ctx* c) { mew_api_hit("CreateDCA"); ret0(c, kFakeHdc); }

void shim_GDI32_CreateCompatibleDC(X64Ctx* c) {
    static int logged = 0;
    if (logged++ < 3) std::fprintf(stderr, "[shim] CreateCompatibleDC -> 假 DC\n");
    ret0(c, kFakeDC);
}
void shim_GDI32_CreateFontIndirectW(X64Ctx* c) { ret0(c, kFakeFont); }
void shim_GDI32_SelectObject(X64Ctx* c) { ret0(c, kFakeFont); }   // 返回「旧对象」，非空即可
void shim_GDI32_DeleteDC(X64Ctx* c) { ret0(c, 1); }
void shim_GDI32_DeleteObject(X64Ctx* c) { ret0(c, 1); }

// ---------------- 版本查询与 GDI 位图（run 46149048002 新暴露的 5 个缺项） ----------------
// 这轮程序第一次走到 SDL 的「Windows 版本判定」和「GDI 位图」两条支路，UNIMPL 表里
// distinct=5 total=12：VerSetConditionMask 6 / VerifyVersionInfoW 2 / CreateBitmap 1 /
// CreateCompatibleBitmap 1 / GetDIBits 2。
// 它们都不是可选探测，是**会让调用方拿错误信息继续跑**的那种，所以按语义给真值。

// VER_SET_CONDITION(mask, type, cond)：type 的第 i 位置位 → 把 cond 的 3 位写进 mask 的第 i*3 位。
void shim_KERNEL32_VerSetConditionMask(X64Ctx* c) {
    uint64_t mask = arg0(c);
    const uint32_t type = (uint32_t)arg1(c);
    const uint8_t cond = (uint8_t)(arg2(c) & 7u);
    for (int i = 0; i < 32; ++i) {
        if (type & (1u << i)) {
            const int shift = i * 3;
            mask &= ~((uint64_t)7u << shift);
            mask |= (uint64_t)cond << shift;
        }
    }
    ret0(c, mask);
}

// 我们恒报 Windows 10（10.0.19041）。返回 FALSE 会让 SDL 退回「老系统」分支，
// 少走 DPI / 输入 / 窗口特性，反而更远；返回 TRUE + ERROR_SUCCESS 最接近真机。
void shim_KERNEL32_VerifyVersionInfoW(X64Ctx* c) {
    mew_api_hit("VerifyVersionInfoW");
    ret0(c, 1);
}

namespace {
constexpr uint64_t kFakeBitmap = 0x7FFE0003B000ULL;   // 与 kFakeDC/kFakeFont 同一段假句柄
}
void shim_GDI32_CreateBitmap(X64Ctx* c) { mew_api_hit("CreateBitmap"); ret0(c, kFakeBitmap); }
void shim_GDI32_CreateCompatibleBitmap(X64Ctx* c) { mew_api_hit("CreateCompatibleBitmap"); ret0(c, kFakeBitmap); }

// GetDIBits(hdc, hbm, start, lines, bits, bmi, usage)：返回拷出的扫描行数。
// bits 非空时把它按 bmi 的头算出的字节数清零（封顶 16 MB，防止上游给个天文数字把我们写飞）。
void shim_GDI32_GetDIBits(X64Ctx* c) {
    mew_api_hit("GetDIBits");
    const uint32_t start = (uint32_t)arg2(c);
    const uint32_t lines = (uint32_t)arg3(c);
    const uint64_t bits  = arg4(c);
    const uint64_t bmi   = arg5(c);
    if (bits && bmi && guest_mapped(bmi, 40) && guest_mapped(bits, 1)) {
        const int32_t w  = (int32_t)mem_read<uint32_t>(c, bmi + 4);
        const int32_t h  = (int32_t)mem_read<uint32_t>(c, bmi + 8);
        const uint16_t bc = mem_read<uint16_t>(c, bmi + 14);
        const uint32_t szimg = mem_read<uint32_t>(c, bmi + 20);
        uint64_t bytes = szimg;
        if (!bytes && w > 0 && h > 0 && bc > 0) {
            bytes = (uint64_t)((int64_t)w * (bc / 8 ? bc / 8 : 1));
            bytes = (bytes + 3) & ~3ULL;
            bytes *= (uint64_t)(h < 0 ? -h : h);
        }
        if (bytes > (16ULL << 20)) bytes = 16ULL << 20;
        if (bytes && guest_mapped(bits, (size_t)bytes)) std::memset(guest_ptr_from_ctx(c, bits), 0, (size_t)bytes);
    }
    (void)start;
    ret0(c, lines);
}
void shim_GDI32_GetDeviceCaps(X64Ctx* c) {
    const int idx = (int)arg1(c);
    int v = 0;
    switch (idx) {
        case 88:  v = 96; break;      // LOGPIXELSY
        case 90:  v = 96; break;      // LOGPIXELSX
        case 12:  v = 32; break;      // BITSPIXEL
        case 14:  v = 1; break;       // PLANES
        case 8:   v = 1920; break;    // HORZRES
        case 10:  v = 1080; break;    // VERTRES
        case 118: v = 1920; break;    // DESKTOPHORZRES
        case 117: v = 1080; break;    // DESKTOPVERTRES
        default:  v = 0; break;
    }
    ret0(c, (uint64_t)v);
}
void shim_GDI32_GetTextMetricsW(X64Ctx* c) {
    const uint64_t tm = arg1(c);
    if (!tm || !guest_mapped(tm, 0x3C)) { ret0(c, 0); return; }
    uint8_t buf[0x3C];
    std::memset(buf, 0, sizeof(buf));
    auto put32 = [&](int off, int32_t v) { std::memcpy(buf + off, &v, 4); };
    put32(0, 19);    // tmHeight
    put32(4, 15);    // tmAscent
    put32(8, 4);     // tmDescent
    put32(12, 4);    // tmInternalLeading
    put32(16, 0);    // tmExternalLeading
    put32(20, 9);    // tmAveCharWidth
    put32(24, 16);   // tmMaxCharWidth
    put32(28, 400);  // tmWeight
    put32(36, 96);   // tmDigitizedAspectX
    put32(40, 96);   // tmDigitizedAspectY
    const uint16_t first = ' ', last = '~', def = '?', brk = ' ';
    std::memcpy(buf + 44, &first, 2);
    std::memcpy(buf + 46, &last, 2);
    std::memcpy(buf + 48, &def, 2);
    std::memcpy(buf + 50, &brk, 2);
    buf[56] = 1;     // tmPitchAndFamily（fixed pitch）
    buf[57] = 0;     // tmCharSet（ANSI_CHARSET）
    std::memcpy(guest_ptr_from_ctx(c, tm), buf, sizeof(buf));
    ret0(c, 1);
}
void shim_GDI32_GetTextExtentPoint32A(X64Ctx* c) {
    const uint64_t s = arg1(c);
    const int n = (int)arg2(c);
    const uint64_t psize = arg3(c);
    (void)s;
    if (!psize || !guest_mapped(psize, 8)) { ret0(c, 0); return; }
    const int32_t cx = (n > 0 ? n : 0) * 9;   // 与 tmAveCharWidth 一致的等宽近似
    const int32_t cy = 19;
    put_i32(c, psize, cx);
    put_i32(c, psize + 4, cy);
    ret0(c, 1);
}

// ---------------- 同一轮里撞到的其余三个 ----------------
// S_HELL32!SHGetFolderPathW(csidl, ...)：游戏用来定位存档目录，给一个固定路径即可。
void shim_SHELL32_SHGetFolderPathW(X64Ctx* c) {
    const uint64_t buf = arg4(c);
    if (!buf) return;
    const uint16_t path[] = {'C', ':', '\\', 'M', 'e', 'w', 'g', 'e', 'n', 'i', 'c', 's', 0};
    if (!guest_mapped(buf, sizeof(path))) { ret0(c, (uint64_t)0x80004005); return; }  // E_FAIL
    std::memcpy(guest_ptr_from_ctx(c, buf), path, sizeof(path));
    static int logged = 0;
    if (logged++ < 3) std::fprintf(stderr, "[shim] SHGetFolderPathW -> C:\\Mewgenics\n");
    ret0(c, 0);   // S_OK
}
// 枚举系统 locale：不回调、直接返 0（FALSE = 一项都没有）。ucrt 会退回默认 locale。
void shim_KERNEL32_EnumSystemLocalesW(X64Ctx* c) { (void)c; ret0(c, 0); }
// 模态对话框：不实现界面，直接返 0（相当于「没弹出来/被取消」）。
void shim_USER32_DialogBoxIndirectParamW(X64Ctx* c) { (void)c; ret0(c, 0); }
