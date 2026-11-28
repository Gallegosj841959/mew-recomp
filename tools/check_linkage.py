#!/usr/bin/env python3
"""Gate: 抓「声明在全局、定义落在匿名 namespace」这类内部链接错误。

背景：run 46183145243 整轮 stage3 失败，唯一原因是
    shims/win32_kernel32.cpp:3472: undefined reference to `fake_gl_on()'
声明 `bool fake_gl_on();` 在文件顶部（全局作用域），定义却写进了匿名 namespace，
于是编译通过、链接才炸，而 shim-syntax 只做 -fsyntax-only，抓不到，40 分钟一轮白跑。

做法：纯词法扫描（不编译），维护花括号深度和 namespace 栈：
  - 顶层（深度 0/1，且不在 namespace 内）出现的函数/变量声明 -> 「对外承诺的名字」
  - 任何定义若落在匿名 namespace 内，就记成「内部链接」
  - 两者相交即报错。
用法：check_linkage.py <file.cpp> [...]
"""
import re
import sys

IDENT = r'[A-Za-z_]\w*'

# extern "C" { ... } 也会制造同名不同链接的坑，一并记录
NS_OPEN = re.compile(r'^\s*(?:inline\s+)?namespace\s*(' + IDENT + r')?\s*\{')
NS_ONE_LINE = re.compile(r'^\s*(?:inline\s+)?namespace\s*(' + IDENT + r')?\s*\{\s*\}')
# 形如 `bool foo(...)` / `static int bar(...)` / `void *baz(...)` 的声明或定义
FUNC_LINE = re.compile(r'^\s*(?:static\s+|inline\s+|extern\s+|__attribute__\(\([^)]*\)\)\s*)*'
                       r'(?:unsigned\s+|signed\s+|const\s+|volatile\s+)*(?:void|bool|int|char|short|long|float|double|'
                       r'size_t|uint\w*|int\w*|DWORD|BOOL|HANDLE|LPVOID|LONG|ULONG|HRESULT|HRGN|HWND|HDC|HGLRC|DWORD_PTR|'
                       + IDENT + r')'
                       r'(?:\s*\*+)?\s+(' + IDENT + r')\s*\(')


def strip_comments(src: str) -> str:
    out = []
    i, n = 0, len(src)
    state = None  # None | 'line' | 'block' | 'str' | 'chr'
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ''
        if state is None:
            if c == '/' and nxt == '/':
                state = 'line'; out.append(' '); i += 2; continue
            if c == '/' and nxt == '*':
                state = 'block'; out.append(' '); i += 2; continue
            if c == '"':
                state = 'str'; out.append(c); i += 1; continue
            if c == "'":
                state = 'chr'; out.append(c); i += 1; continue
            out.append(c); i += 1; continue
        if state == 'line':
            if c == '\n':
                state = None; out.append('\n')
            else:
                out.append(' ')
            i += 1; continue
        if state == 'block':
            if c == '*' and nxt == '/':
                state = None; out.append('  '); i += 2; continue
            out.append('\n' if c == '\n' else ' '); i += 1; continue
        # string / char literal
        out.append(c)
        if c == '\\' and i + 1 < n:
            out.append(src[i + 1]); i += 2; continue
        if (state == 'str' and c == '"') or (state == 'chr' and c == "'"):
            state = None
        i += 1
    return ''.join(out)


def scan(path):
    src = strip_comments(open(path, encoding='utf-8', errors='replace').read())
    depth = 0
    ns_stack = []          # [(depth_at_open, name_or_None)]
    globals_declared = {}  # name -> line
    defs = []              # (name, line, in_anon_ns)
    for lineno, line in enumerate(src.splitlines(), 1):
        m = NS_ONE_LINE.match(line)
        if m:
            continue
        m = NS_OPEN.match(line)
        if m:
            ns_stack.append((depth + line.count('{'), m.group(1)))
            depth += line.count('{') - line.count('}')
            continue
        in_ns = bool(ns_stack)
        in_anon = any(name is None for _, name in ns_stack)
        stripped = line.strip()
        fm = FUNC_LINE.match(line)
        if fm and not stripped.startswith(('//', '/*', '*', '#')):
            name = fm.group(1)
            body_here = '{' in line[fm.end():]
            semi_here = ';' in line[fm.end():]
            if body_here or (not semi_here and '{' in line):
                defs.append((name, lineno, in_anon))
            elif semi_here and not in_ns:
                globals_declared.setdefault(name, lineno)
            # 定义也可能从下一行开始（换行写 {）
            elif not semi_here and not body_here and not in_ns:
                globals_declared.setdefault(name, lineno)
        # 更新深度（先按上面 namespace 分支已处理过的跳过）
        if not NS_OPEN.match(line):
            depth += line.count('{') - line.count('}')
            while ns_stack and depth < ns_stack[-1][0]:
                ns_stack.pop()
    bad = []
    for name, line, in_anon in defs:
        if in_anon and name in globals_declared:
            bad.append((path, name, line, globals_declared[name]))
    return globals_declared, defs, bad


def main(argv):
    if len(argv) < 2:
        print('usage: check_linkage.py FILE.cpp [...]', file=sys.stderr)
        return 2
    failures = []
    for path in argv[1:]:
        try:
            decls, defs, bad = scan(path)
        except OSError as e:
            print('ERROR %s: %s' % (path, e), file=sys.stderr)
            return 2
        print('[linkage] %s: 顶层声明 %d, 函数定义 %d' % (path, len(decls), len(defs)))
        for p, name, line, decl_line in bad:
            failures.append((p, name, line, decl_line))
    if failures:
        for p, name, line, decl_line in failures:
            print('::error title=internal-linkage::%s:%d 定义在匿名 namespace 内，但 %d 行在全局声明了 %s() '
                  '-> 链接期会 undefined reference' % (p, line, decl_line, name))
        print('内部链接门禁未通过：%d 处' % len(failures))
        return 1
    print('内部链接门禁通过')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
