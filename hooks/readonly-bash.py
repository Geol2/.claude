#!/usr/bin/env python3
"""Claude Code PreToolUse hook: Bash 명령을 읽기 전용으로 제한한다.

stdin 으로 hook 입력 JSON 을 받아 `.tool_input.command` 를 검사한다.
  - 허용: exit 0, 출력 없음
  - 차단: 사유를 stderr 에 쓰고 exit 2
JSON 파싱 실패, command 없음, 셸 구문 파싱 실패는 모두 차단한다(fail closed).

모드
  --mode strict       허용 목록. 조회용 명령만 통과 (legacy-analyzer). awk 계열은 통째로 막는다.
                      명령 치환($(...), 백틱), 따옴표 밖/큰따옴표 안의 변수 확장($X, ${X}, $'..'),
                      중괄호 확장({a,b}, {a..b})은 인자를 바꿔치기할 수 있으므로 통째로 막는다.
  --mode no-mutation  차단 목록. 상태를 바꾸는 명령만 막고 빌드·테스트는 통과 (reviewer)
                      명령 치환은 안쪽 명령을 같은 규칙으로 다시 검사한다.

한계
  - python 이 PATH 에 없으면 hook 자체가 실행되지 않고(exit 127), Claude Code 는 이를
    차단이 아닌 hook 오류로 처리하므로 fail-open 이 된다.
  - no-mutation 은 차단 목록이라 완전하지 않다. python -c, node -e, make, 스크립트 파일 실행,
    git alias(저장소/사용자 설정), 변수 확장 결과 등은 막지 못한다.
  - no-mutation 은 빌드 산출물 때문에 cp, touch, mkdir 을 허용한다.
  - 저장소 .git/config 에 diff.external·textconv 등이 이미 설정돼 있으면 git diff/log 가 그 명령을 실행한다
    (`--git-dir` 로 다른 저장소를 지정하는 경우 포함).
  - glob(*, ?)은 검사하지 않는다. `find * -print`, `sed -n p *` 처럼 쓰면 `-delete` 같은 이름의
    파일이 있을 때 옵션으로 주입될 수 있다(악의적 파일명이 이미 있어야 하는 경우).
  - no-mutation 이 막지 않는 쓰기 경로: cp, touch, `cmd /c copy`, `perl -e`(open/unlink),
    awk -f/-E 스크립트 파일, sed -f 스크립트 파일, docker `--volumes-from`·`docker cp`·`volume create`.
  - awk 인라인 프로그램은 정규식/나눗셈 구분을 휴리스틱으로 판정하므로, 의도적으로 만든 프로그램
    (`x++ / ..`, `$/#/`, `exit /#/`)으로 파이프·리다이렉트를 숨길 수 있다(no-mutation 만 해당,
    strict 는 awk 자체를 막는다). 판정은 gawk 기준이며 mawk·busybox awk 와의 차이는 확인하지 않았다.
"""

import json
import re
import shlex
import sys

MSG = "읽기 전용 에이전트라 이 명령은 실행할 수 없습니다: "
MAX_DEPTH = 8
SUBST = "__SUBST__"


class Blocked(Exception):
    def __init__(self, segment):
        super().__init__(segment)
        self.segment = segment


# ---------------------------------------------------------------------------
# 셸 문자열 스캐너
# ---------------------------------------------------------------------------

SEPARATOR_CHARS = set(";|&()\n")
WORD_END = set(" \t\n;|&<>()")
ALLOWED_REDIRECT_TARGETS = {"/dev/null", "/dev/stdout", "/dev/stderr", "nul"}
VAR_START_DQ = set("_{@*#?$!-")
# 큰따옴표 안에서만 허용: 값이 옵션이 될 수 없고 strict 에서 다시 설정할 수 없다.
# 따옴표 없이 쓰면 값에 공백이 있을 때 단어가 나뉘어 옵션이 생길 수 있으므로 막는다.
SAFE_VARS = {"HOME", "PWD"}


def _dollar_expands(s, i, in_dq):
    """s[i] == '$' 가 인자를 바꿔치기할 수 있는 확장인지.
    $? $$ $# 는 숫자라 허용하고, "$HOME" "${HOME}" "$PWD" 는 큰따옴표 안에서만 허용한다."""
    nxt = s[i + 1:i + 2]
    if not nxt or nxt in "?$#":
        return False
    if nxt == "{":
        j = s.find("}", i + 2)
        return j < 0 or not in_dq or s[i + 2:j] not in SAFE_VARS
    if nxt.isalpha() or nxt == "_":
        name = re.match(r"[A-Za-z_][A-Za-z0-9_]*", s[i + 1:]).group(0)
        return not in_dq or name not in SAFE_VARS
    if not in_dq and nxt in "'\"":
        return True
    return nxt.isdigit() or nxt in "@*!-"


def _skip_single_quote(s, i):
    """s[i] == "'" 일 때 닫는 따옴표 다음 인덱스를 돌려준다."""
    j = s.find("'", i + 1)
    if j < 0:
        raise ValueError("닫히지 않은 작은따옴표")
    return j + 1


def _find_backtick_end(s, i):
    """s[i] == '`' 일 때 닫는 백틱 인덱스."""
    j = i + 1
    while j < len(s):
        if s[j] == "\\":
            j += 2
            continue
        if s[j] == "`":
            return j
        j += 1
    raise ValueError("닫히지 않은 백틱")


def _find_paren_end(s, i):
    """s[i] 가 여는 괄호 바로 다음 위치일 때, 짝이 맞는 ')' 인덱스."""
    depth = 1
    j = i
    while j < len(s):
        c = s[j]
        if c == "\\":
            j += 2
            continue
        if c == "'":
            j = _skip_single_quote(s, j)
            continue
        if c == '"':
            j += 1
            while j < len(s) and s[j] != '"':
                j += 2 if s[j] == "\\" else 1
            if j >= len(s):
                raise ValueError("닫히지 않은 큰따옴표")
            j += 1
            continue
        if c == "`":
            j = _find_backtick_end(s, j) + 1
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    raise ValueError("닫히지 않은 괄호")


def _read_word(s, i):
    """공백을 건너뛰고 단어 하나를 읽는다. (단어 원문, 따옴표 제거본, 다음 인덱스)."""
    while i < len(s) and s[i] in " \t":
        i += 1
    start = i
    out = []
    while i < len(s) and s[i] not in WORD_END:
        c = s[i]
        if c == "'":
            j = _skip_single_quote(s, i)
            out.append(s[i + 1:j - 1])
            i = j
        elif c == '"':
            j = i + 1
            while j < len(s) and s[j] != '"':
                j += 2 if s[j] == "\\" else 1
            if j >= len(s):
                raise ValueError("닫히지 않은 큰따옴표")
            out.append(s[i + 1:j])
            i = j + 1
        elif c == "\\" and i + 1 < len(s):
            out.append(s[i + 1])
            i += 2
        elif c == "$" and s[i + 1:i + 2] == "(":
            j = _find_paren_end(s, i + 2)
            out.append(s[i:j + 1])
            i = j + 1
        elif c == "`":
            j = _find_backtick_end(s, i)
            out.append(s[i:j + 1])
            i = j + 1
        else:
            out.append(c)
            i += 1
    return s[start:i], "".join(out), i


def _heredoc_substitutions(body):
    """따옴표 없는 heredoc 본문에서 명령 치환을 꺼낸다."""
    subs = []
    i = 0
    while i < len(body):
        c = body[i]
        if c == "\\":
            i += 2
            continue
        if c == "$" and body[i + 1:i + 2] == "(":
            j = _find_paren_end(body, i + 2)
            subs.append(body[i + 2:j])
            i = j + 1
            continue
        if c == "`":
            j = _find_backtick_end(body, i)
            subs.append(body[i + 1:j])
            i = j + 1
            continue
        i += 1
    return subs


def pop_fd_digits(buf):
    """리다이렉트 앞의 fd 번호(2> 의 2)가 독립된 단어면 버퍼에서 지운다."""
    k = len(buf)
    while k > 0 and buf[k - 1].isdigit():
        k -= 1
    if k < len(buf) and (k == 0 or buf[k - 1] in " \t"):
        del buf[k:]


def _is_brace_expansion(s, i):
    """s[i] == '{' 가 {a,b} 나 {a..b} 형태의 중괄호 확장으로 시작하는지."""
    j = i + 1
    while j < len(s) and s[j] not in " \t\n;|&<>()}":
        j += 1
    if j >= len(s) or s[j] != "}":
        return False
    inner = s[i + 1:j]
    return "," in inner or ".." in inner


class Segment:
    def __init__(self, raw, text, flags):
        self.raw = raw.strip()
        self.text = text
        self.bad_redirect = flags["redirect"]
        self.has_subst = flags["subst"]          # $(...) / 백틱 (결과가 인자로 들어감)
        self.has_expansion = flags["expansion"]  # $X, ${X}, $'..', {a,b}


def _new_flags():
    return {"redirect": False, "subst": False, "expansion": False}


def scan(s):
    """명령 문자열을 세그먼트와 명령 치환 목록으로 나눈다.

    세그먼트 text 에서는 허용된 리다이렉트와 입력 리다이렉트 연산자가 빠지고,
    명령 치환은 자리표시자로 바뀐다. 파싱할 수 없으면 ValueError.
    """
    segments = []
    subs = []
    buf = []
    seg_start = 0
    flags = _new_flags()
    pending_heredocs = []  # (delimiter, strip_tabs, quoted)
    i = 0
    n = len(s)

    def at_word_start():
        return not buf or buf[-1] in " \t"

    def end_segment(end):
        nonlocal buf, flags
        segments.append(Segment(s[seg_start:end], "".join(buf), flags))
        buf = []
        flags = _new_flags()

    def add_sub(inner, process=False):
        subs.append(inner)
        if not process:
            flags["subst"] = True
        buf.append(" " + SUBST + " ")

    while i < n:
        c = s[i]

        # 줄 이어짐 / 이스케이프
        if c == "\\":
            if s[i + 1:i + 2] == "\n":
                i += 2
                continue
            buf.append(s[i:i + 2])
            i += 2
            continue

        if c == "'":
            j = _skip_single_quote(s, i)
            buf.append(s[i:j])
            i = j
            continue

        if c == '"':
            buf.append('"')
            i += 1
            while True:
                if i >= n:
                    raise ValueError("닫히지 않은 큰따옴표")
                d = s[i]
                if d == '"':
                    buf.append('"')
                    i += 1
                    break
                if d == "\\":
                    buf.append(s[i:i + 2])
                    i += 2
                    continue
                if d == "$" and s[i + 1:i + 2] == "(":
                    j = _find_paren_end(s, i + 2)
                    subs.append(s[i + 2:j])
                    flags["subst"] = True
                    buf.append(SUBST)
                    i = j + 1
                    continue
                if d == "`":
                    j = _find_backtick_end(s, i)
                    subs.append(s[i + 1:j])
                    flags["subst"] = True
                    buf.append(SUBST)
                    i = j + 1
                    continue
                if d == "$" and _dollar_expands(s, i, True):
                    flags["expansion"] = True
                buf.append(d)
                i += 1
            continue

        if c == "$" and s[i + 1:i + 2] == "(":
            j = _find_paren_end(s, i + 2)
            add_sub(s[i + 2:j])
            i = j + 1
            continue

        if c == "$":
            if _dollar_expands(s, i, False):
                flags["expansion"] = True
            buf.append(c)
            i += 1
            continue

        if c == "{" and _is_brace_expansion(s, i):
            flags["expansion"] = True
            buf.append(c)
            i += 1
            continue

        if c == "`":
            j = _find_backtick_end(s, i)
            add_sub(s[i + 1:j])
            i = j + 1
            continue

        if c in "<>" and s[i + 1:i + 2] == "(":
            j = _find_paren_end(s, i + 2)
            add_sub(s[i + 2:j], process=True)
            i = j + 1
            continue

        if c == "#" and at_word_start():
            j = s.find("\n", i)
            i = n if j < 0 else j
            continue

        # 출력 리다이렉트: >, >>, >|, >&N, &>, &>>
        if c == ">" or (c == "&" and s[i + 1:i + 2] == ">"):
            pop_fd_digits(buf)
            k = i + 2 if c == "&" else i + 1
            if s[k:k + 1] in (">", "|"):
                k += 1
            dup = False
            if c == ">" and s[k:k + 1] == "&":
                dup = True
                k += 1
            _, target, k = _read_word(s, k)
            if not target:
                raise ValueError("리다이렉트 대상 없음")
            if dup and (target.isdigit() or target == "-"):
                pass
            elif target.lower() in ALLOWED_REDIRECT_TARGETS:
                pass
            else:
                flags["redirect"] = True
            buf.append(" ")
            i = k
            continue

        # 입력 리다이렉트와 heredoc
        if c == "<":
            if s[i + 1:i + 3] == "<<":  # here-string: stdin 으로 들어가는 데이터
                raw, _, k = _read_word(s, i + 3)
                inner = _heredoc_substitutions(raw)
                if inner:
                    subs.extend(inner)
                    flags["subst"] = True
                buf.append(" ")
                i = k
                continue
            if s[i + 1:i + 2] == "<":  # heredoc
                k = i + 2
                strip_tabs = False
                if s[k:k + 1] == "-":
                    strip_tabs = True
                    k += 1
                raw, delim, k = _read_word(s, k)
                if not delim:
                    raise ValueError("heredoc 구분자 없음")
                quoted = any(q in raw for q in "'\"\\")
                pending_heredocs.append((delim, strip_tabs, quoted))
                buf.append(" ")
                i = k
                continue
            pop_fd_digits(buf)
            k = i + 1
            if s[k:k + 1] == "&":
                k += 1
            raw, word, k = _read_word(s, k)  # 입력 파일: 인자가 아니므로 버퍼에서 뺀다
            if not word:
                raise ValueError("리다이렉트 대상 없음")
            inner = _heredoc_substitutions(raw)
            if inner:
                subs.extend(inner)
                flags["subst"] = True
            buf.append(" ")
            i = k
            continue

        if c == "\n":
            end_segment(i)
            i += 1
            for delim, strip_tabs, quoted in pending_heredocs:
                body = []
                while i < n:
                    j = s.find("\n", i)
                    line = s[i:] if j < 0 else s[i:j]
                    i = n if j < 0 else j + 1
                    check = line.lstrip("\t") if strip_tabs else line
                    if check == delim:
                        break
                    body.append(line)
                if not quoted:
                    subs.extend(_heredoc_substitutions("\n".join(body)))
            pending_heredocs = []
            seg_start = i
            continue

        if c in SEPARATOR_CHARS:
            end_segment(i)
            i += 1
            if c in "|&" and s[i:i + 1] in ("|", "&"):  # ||, &&, |&
                i += 1
            elif c == ";" and s[i:i + 1] == ";":  # ;;
                i += 1
            seg_start = i
            continue

        buf.append(c)
        i += 1

    end_segment(n)
    return segments, subs


# ---------------------------------------------------------------------------
# 공통 토큰 처리
# ---------------------------------------------------------------------------

ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])?\+?=(.*)$", re.S)
LEADING_KEYWORDS = {"!", "{", "if", "then", "do", "else", "elif", "while", "until"}
NOOP_KEYWORDS = {"}", "fi", "done", "esac"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
WRAPPERS = {"nohup", "builtin", "exec", "time", "command", "env", "nice", "timeout", "stdbuf",
            "sudo", "xargs"}
STRICT_WRAPPERS = {"xargs", "env", "time", "command", "timeout", "nice", "stdbuf"}
# xargs 가 stdin 에서 읽은 단어를 옵션으로 덧붙여도 상태를 바꿀 수 없는 명령
XARGS_SAFE = {"grep", "egrep", "fgrep", "rg", "wc", "cat", "head", "tail", "ls", "stat",
              "basename", "dirname", "realpath", "echo"}

AWK_NAMES = {"awk", "gawk", "mawk", "nawk"}
AWK_HINT = " (strict 모드에서는 awk를 쓸 수 없습니다. grep/sed -n/cut 등을 쓰세요)"

STRICT_ENV = {"LANG", "LANGUAGE", "TZ", "NO_COLOR", "COLUMNS", "LINES", "TERM"}
CAT_PAGER_ENV = {"GIT_PAGER", "PAGER"}
NM_ENV_BLOCKED = {"EDITOR", "VISUAL", "LD_PRELOAD", "LD_LIBRARY_PATH", "BASH_ENV", "ENV",
                  "LESSOPEN", "LESSCLOSE", "SHELLOPTS", "PROMPT_COMMAND"}


def env_assign_ok(token, mode):
    m = ASSIGN_RE.match(token)
    name, value = m.group(1), m.group(3)
    if name in CAT_PAGER_ENV:
        return value in ("cat", "") if mode == "no-mutation" else value == "cat"
    if mode == "strict":
        return name in STRICT_ENV or name.startswith("LC_")
    if name.startswith("GIT_") or name.startswith("DYLD_") or name in NM_ENV_BLOCKED:
        return False
    return True


def cmd_name(token):
    name = re.split(r"[\\/]", token)[-1].lower()
    if name.endswith(".exe"):
        name = name[:-4]
    return name


def is_dynamic(token):
    return "$" in token or SUBST in token


def is_short_cluster(tok):
    return len(tok) > 1 and tok[0] == "-" and tok[1] != "-"


def long_prefix_of(arg, full, min_len=3):
    """arg 가 GNU getopt 식 축약을 포함해 긴 옵션 full 을 가리키는지."""
    base = arg.split("=", 1)[0]
    return base.startswith("--") and len(base) >= min_len and full.startswith(base)


def positionals(args, value_opts=()):
    """옵션과 옵션 값을 뺀 위치 인자."""
    out = []
    skip = False
    after_dd = False
    for a in args:
        if skip:
            skip = False
            continue
        if after_dd:
            out.append(a)
            continue
        if a == "--":
            after_dd = True
            continue
        if a.startswith("-") and a != "-":
            if a in value_opts:
                skip = True
            continue
        out.append(a)
    return out


def first_positional(args, value_opts=()):
    p = positionals(args, value_opts)
    return p[0] if p else None


def unwrap(name, args):
    """래퍼 명령의 안쪽 명령 토큰. env 는 VAR=x 대입을 앞에 남겨 둔다."""
    if name in ("nohup", "builtin", "exec", "time"):
        rest = list(args)
        while rest and rest[0].startswith("-"):
            rest.pop(0)
        return rest
    if name == "command":
        rest = list(args)
        while rest and rest[0].startswith("-"):
            if rest[0] in ("-v", "-V"):
                return []  # 경로 조회만 한다
            rest.pop(0)
        return rest
    if name == "env":
        rest = list(args)
        out = []
        while rest:
            a = rest[0]
            if a in ("-u", "--unset", "-C", "--chdir"):
                rest = rest[2:]
            elif a in ("-S", "--split-string"):
                return out + (shlex.split(rest[1]) + rest[2:] if len(rest) > 1 else [])
            elif a.startswith("--split-string="):
                return out + shlex.split(a.split("=", 1)[1]) + rest[1:]
            elif is_short_cluster(a):
                # -vS 'cmd', -iS'cmd', -u NAME 처럼 묶음 안의 값 옵션을 처리한다
                rest.pop(0)
                body = a[1:]
                for k, ch in enumerate(body):
                    if ch in "SuC":
                        val = body[k + 1:]
                        if not val:
                            if not rest:
                                return out
                            val = rest.pop(0)
                        if ch == "S":
                            return out + shlex.split(val) + rest
                        break
            elif a.startswith("-"):
                rest.pop(0)
            elif ASSIGN_RE.match(a):
                out.append(rest.pop(0))
            else:
                break
        return out + rest
    if name == "nice":
        rest = list(args)
        while rest and rest[0].startswith("-"):
            rest = rest[2:] if rest[0] in ("-n", "--adjustment") else rest[1:]
        return rest
    if name == "timeout":
        rest = list(args)
        while rest and rest[0].startswith("-"):
            rest = rest[2:] if rest[0] in ("-s", "--signal", "-k", "--kill-after") else rest[1:]
        return rest[1:]  # duration
    if name == "stdbuf":
        rest = list(args)
        while rest and rest[0].startswith("-"):
            rest = rest[2:] if rest[0] in ("-i", "-o", "-e", "--input", "--output", "--error") else rest[1:]
        return rest
    if name == "sudo":
        rest = list(args)
        while rest and rest[0].startswith("-"):
            rest = rest[2:] if rest[0] in ("-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U") else rest[1:]
        return rest
    if name == "xargs":
        value_opts = {"-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a", "--max-args",
                      "--max-procs", "--max-lines", "--delimiter", "--arg-file", "--max-chars"}
        rest = list(args)
        while rest and rest[0].startswith("-") and rest[0] != "-":
            rest = rest[2:] if rest[0] in value_opts else rest[1:]
        return rest if rest else ["echo"]
    raise AssertionError(name)


def shell_reads_stdin(args):
    """bash/sh 가 스크립트 파일 없이 stdin(파이프·heredoc·<)에서 명령을 읽는지."""
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a in ("-o", "+o", "--rcfile", "--init-file"):
            skip = True
            continue
        if a == "--":
            continue
        if (a.startswith("-") or a.startswith("+")) and len(a) > 1:
            if is_short_cluster(a) and "s" in a[1:]:
                return True
            continue
        return False  # 스크립트 파일
    return True


def shell_script_arg(args):
    """bash -c 'script' 의 script. -c 가 없으면 None."""
    for idx, a in enumerate(args):
        if is_short_cluster(a) and "c" in a[1:]:
            return args[idx + 1] if idx + 1 < len(args) else ""
        if not a.startswith("-"):
            return None
    return None


# ---------------------------------------------------------------------------
# git
# ---------------------------------------------------------------------------

GIT_GLOBAL_VALUE_OPTS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix",
                         "--config-env"}


def split_git(args):
    """(global 옵션 목록, 서브커맨드, 나머지)"""
    globs = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in GIT_GLOBAL_VALUE_OPTS:
            globs.extend(args[i:i + 2])
            i += 2
            continue
        if a.startswith("-"):
            globs.append(a)
            i += 1
            continue
        return globs, a, args[i + 1:]
    return globs, None, []


def git_globals_unsafe(globs):
    """임의 명령 실행으로 이어질 수 있는 git 전역 옵션(-c, --config-env, --exec-path=)."""
    for g in globs:
        if g == "-c" or g.startswith("--config-env") or g.startswith("--exec-path="):
            return True
    return False


BRANCH_LIST_FLAGS = {"-a", "--all", "-r", "--remotes", "-l", "--list", "-v", "-vv", "--verbose",
                     "--show-current", "-i", "--ignore-case", "--color", "--no-color", "--column",
                     "--no-column", "--abbrev", "--no-abbrev", "--omit-empty"}
BRANCH_LIST_VALUE = {"--contains", "--no-contains", "--merged", "--no-merged", "--points-at",
                     "--sort", "--format"}


def git_branch_is_list(rest):
    listing = False
    skip = False
    pos = []
    for a in rest:
        if skip:
            skip = False
            continue
        base = a.split("=", 1)[0]
        if base in BRANCH_LIST_VALUE:
            if "=" not in a and base in ("--sort", "--format"):
                skip = True
            continue
        if a.startswith("--abbrev=") or a.startswith("--color=") or a.startswith("--column="):
            continue
        if a in BRANCH_LIST_FLAGS:
            if a in ("-l", "--list"):
                listing = True
            continue
        if a.startswith("-"):
            return False
        pos.append(a)
    # --contains/--merged 다음 커밋 인자는 위치 인자로 잡힐 수 있으므로,
    # 그런 옵션이 있으면 생성으로 보지 않는다.
    has_filter = any(a.split("=", 1)[0] in BRANCH_LIST_VALUE - {"--sort", "--format"} for a in rest)
    return not pos or listing or has_filter


TAG_LIST_FLAGS = {"-l", "--list", "-i", "--ignore-case", "--color", "--no-color", "--column",
                  "--no-column", "--omit-empty"}
TAG_LIST_VALUE = {"--sort", "--format", "--contains", "--no-contains", "--merged", "--no-merged",
                  "--points-at"}


def git_tag_is_list(rest):
    if not rest:
        return True
    listing = False
    skip = False
    for a in rest:
        if skip:
            skip = False
            continue
        base = a.split("=", 1)[0]
        if a in ("-l", "--list"):
            listing = True
            continue
        if a in TAG_LIST_FLAGS or re.fullmatch(r"-n\d*", a) or a.startswith("--color="):
            continue
        if base in TAG_LIST_VALUE:
            if "=" not in a:
                skip = True
            continue
        if a.startswith("-"):
            return False
    return listing


GIT_STRICT_READ = {"log", "blame", "show", "diff", "status", "grep", "ls-files", "ls-tree",
                   "rev-parse", "shortlog", "cat-file", "describe", "merge-base", "rev-list",
                   "for-each-ref", "name-rev"}
GIT_CONFIG_READ_FLAGS = {"--get", "--get-all", "--get-regexp", "--list", "-l"}
GIT_CONFIG_STRICT_FLAGS = GIT_CONFIG_READ_FLAGS | {
    "--global", "--system", "--local", "--worktree", "--show-origin", "--show-scope", "--null",
    "-z", "--name-only", "--includes", "--no-includes"}


def strict_git_config(rest):
    if rest and rest[0] in ("get", "list"):
        extra = {"--all", "--regexp", "--fixed-value"}
        return all(not a.startswith("-") or a in GIT_CONFIG_STRICT_FLAGS or a in extra
                   or a.startswith("--value=") or a.startswith("--url=") or a.startswith("--type=")
                   for a in rest[1:])
    has_read = False
    skip = False
    for a in rest:
        if skip:
            skip = False
            continue
        if a in ("-f", "--file", "--blob"):
            skip = True
            continue
        if a.startswith("--file=") or a.startswith("--blob=") or a.startswith("--type="):
            continue
        if a in GIT_CONFIG_STRICT_FLAGS:
            has_read = has_read or a in GIT_CONFIG_READ_FLAGS
            continue
        if a.startswith("-"):
            return False
    return has_read


def git_grep_pager_opt(a):
    """git grep -O<cmd> / --open-files-in-pager(축약 포함): 페이저로 임의 명령을 실행한다."""
    return (is_short_cluster(a) and "O" in a[1:]) or long_prefix_of(a, "--open-files-in-pager", 4)


def strict_git(args):
    globs, sub, rest = split_git(args)
    if git_globals_unsafe(globs) or sub is None:
        return False
    for a in rest:
        base = a.split("=", 1)[0]
        if base == "--output":
            return False  # git diff/log --output=<file> 은 파일을 쓴다
        if long_prefix_of(a, "--ext-diff", 5) or long_prefix_of(a, "--textconv", 7):
            return False  # 외부 diff/textconv 드라이버 실행
        if sub == "cat-file" and base == "--filters":
            return False
        if sub == "grep" and git_grep_pager_opt(a):
            return False  # 페이저로 임의 명령 실행
    if sub in GIT_STRICT_READ:
        return True
    if sub == "branch":
        return git_branch_is_list(rest)
    if sub == "remote":
        return all(a in ("-v", "--verbose") for a in rest)
    if sub == "tag":
        return git_tag_is_list(rest)
    if sub == "reflog":
        return not rest or rest[0] in ("show", "list") or rest[0].startswith("-")
    if sub == "config":
        return strict_git_config(rest)
    return False


GIT_BLOCKED = {"format-patch", "commit", "push", "pull", "reset", "checkout", "switch",
               "restore", "merge",
               "rebase", "cherry-pick", "revert", "am", "apply", "add", "rm", "mv", "clean",
               "init", "clone", "update-ref", "gc", "prune", "filter-branch", "filter-repo",
               "replace", "update-index", "symbolic-ref", "commit-tree", "write-tree",
               "read-tree", "checkout-index"}


def git_config_is_read(rest):
    write_flags = {"--unset", "--unset-all", "--add", "--replace-all", "--rename-section",
                   "--remove-section", "-e", "--edit"}
    if rest and rest[0] in ("set", "unset", "rename-section", "remove-section", "edit"):
        return False
    if rest and rest[0] in ("get", "list"):
        return True
    if any(a in write_flags for a in rest):
        return False
    if any(a in ("--get", "--get-all", "--get-regexp", "--get-urlmatch", "-l", "--list",
                 "--get-color", "--get-colorbool") for a in rest):
        return True
    pos = positionals(rest, {"-f", "--file", "--blob", "--type", "--default"})
    return len(pos) <= 1


def no_mutation_git(args):
    globs, sub, rest = split_git(args)
    if git_globals_unsafe(globs):
        return False
    if sub is None:
        return True
    if is_dynamic(sub) or sub in GIT_BLOCKED:
        return False
    if any(a.split("=", 1)[0] == "--output" for a in rest):
        return False  # diff/log --output=<file>
    if sub == "grep" and any(git_grep_pager_opt(a) for a in rest):
        return False
    if sub == "archive" and any(a == "-o" or a.startswith("-o") and is_short_cluster(a)
                                or long_prefix_of(a, "--output", 5) for a in rest):
        return False
    if sub == "bundle":
        return bool(rest) and rest[0] in ("verify", "list-heads")
    if sub == "stash":
        return bool(rest) and rest[0] in ("list", "show")
    if sub == "tag":
        return git_tag_is_list(rest)
    if sub == "branch":
        return git_branch_is_list(rest)
    if sub == "config":
        return git_config_is_read(rest)
    if sub == "remote":
        return not rest or rest[0] in ("-v", "--verbose", "show", "get-url")
    if sub == "bisect":
        return bool(rest) and rest[0] in ("log", "visualize", "view")
    if sub == "sparse-checkout":
        return bool(rest) and rest[0] == "list"
    if sub in ("worktree", "notes", "submodule", "reflog", "lfs"):
        return bool(rest) and rest[0] in ("list", "show", "status", "summary", "ls-files")
    return True


# ---------------------------------------------------------------------------
# strict (허용 목록)
# ---------------------------------------------------------------------------

STRICT_SIMPLE = {"grep", "egrep", "fgrep", "ls", "cat", "head", "tail", "wc", "cut", "tr",
                 "stat", "pwd", "echo", "which", "diff", "basename", "dirname", "realpath",
                 "test", "[", "[[", "du", "true", "false", ":"}
FIND_BLOCKED = {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fls"}


def find_unsafe_option(a):
    return a in FIND_BLOCKED or a.startswith("-fprint")


def sed_in_place(args):
    for a in args:
        if long_prefix_of(a, "--in-place", 4):
            return True
        if is_short_cluster(a) and "i" in re.match(r"-[A-Za-z]*", a).group(0):
            return True
    return False


# --- sed 스크립트 허용형 판정 -------------------------------------------------

SED_SIMPLE_CMDS = set("pdDnNPhHgGxzlqQ=F")
SED_FLAG_OPTS = set("nErsuz")
SED_LONG_FLAGS = {"--quiet", "--silent", "--regexp-extended", "--null-data", "--separate",
                  "--unbuffered", "--posix", "--sandbox", "--debug"}


def _sed_delim_end(s, i, d, brackets=True):
    """s[i:] 에서 구분자 d 의 위치. 정규식이면 [...] 안의 d 는 건너뛴다(GNU sed 동작)."""
    while i < len(s):
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "\n":
            return -1
        if brackets and c == "[":
            j = i + 1
            if s[j:j + 1] == "^":
                j += 1
            if s[j:j + 1] == "]":
                j += 1
            while j < len(s) and s[j] != "]":
                if s[j] == "[" and s[j + 1:j + 2] in (".", ":", "="):
                    close = s.find(s[j + 1] + "]", j + 2)
                    if close < 0:
                        return -1
                    j = close + 2
                    continue
                j += 1
            if j >= len(s):
                return -1
            i = j + 1
            continue
        if c == d:
            return i
        i += 1
    return -1


def _sed_address(s, i):
    """주소 하나를 읽고 다음 인덱스를 돌려준다(-1 은 해석 실패)."""
    if i >= len(s):
        return i
    c = s[i]
    if c.isdigit():
        while i < len(s) and s[i].isdigit():
            i += 1
        if s[i:i + 1] == "~":
            i += 1
            while i < len(s) and s[i].isdigit():
                i += 1
        return i
    if c == "$":
        return i + 1
    if c == "/" or c == "\\":
        if c == "\\":
            if i + 1 >= len(s):
                return -1
            d, start = s[i + 1], i + 2
        else:
            d, start = "/", i + 1
        e = _sed_delim_end(s, start, d)
        if e < 0:
            return -1
        i = e + 1
        while i < len(s) and s[i] in "IM":
            i += 1
        return i
    return i


def sed_script_safe(s, lenient=False):
    """허용한 sed 명령(p d q = s y 분기 등)만 있는지. e/w/W/r/R/a/i/c 와 s 의 e/w 플래그는 거부.
    lenient(no-mutation)면 출력만 하는 a/i/c/r/R/v 는 허용하고 e/w/W 만 거부한다."""
    i = 0
    n = len(s)
    while True:
        while i < n and s[i] in " \t\n;":
            i += 1
        if i >= n:
            return True
        if s[i] == "#":
            j = s.find("\n", i)
            i = n if j < 0 else j
            continue
        start = i
        i = _sed_address(s, i)
        if i < 0:
            return False
        if i > start and s[i:i + 1] == ",":
            i += 1
            if s[i:i + 1] in ("+", "~"):
                i += 1
                while i < n and s[i].isdigit():
                    i += 1
            else:
                second = i
                i = _sed_address(s, i)
                if i < 0 or i == second:
                    return False
        while i < n and s[i] in " \t!":
            i += 1
        if i >= n:
            return False
        c = s[i]
        i += 1
        if c in "{}":
            continue
        if c in SED_SIMPLE_CMDS:
            if c in "lqQ":
                while i < n and s[i] in " \t":
                    i += 1
                while i < n and s[i].isdigit():
                    i += 1
        elif c in "sy":
            if i >= n or s[i] in "\n\\":
                return False
            d = s[i]
            e1 = _sed_delim_end(s, i + 1, d)
            if e1 < 0:
                return False
            e2 = _sed_delim_end(s, e1 + 1, d, brackets=(c == "y"))
            if e2 < 0:
                return False
            i = e2 + 1
            if c == "s":
                while i < n and (s[i] in "gpiImM" or s[i].isdigit()):
                    i += 1
        elif c in "btT":
            while i < n and s[i] not in ";\n}":
                i += 1
        elif c == ":":
            while i < n and s[i] not in ";\n":
                i += 1
        elif lenient and c in "aicrRv":
            while i < n and s[i] != "\n":
                i += 1
        else:
            return False  # e w W r R a i c v 등
        while i < n and s[i] in " \t":
            i += 1
        if i < n and s[i] not in ";\n}":
            return False


def strict_sed(args, lenient=False):
    """strict 는 허용형으로 판정한다. lenient(no-mutation)는 -i 와 e/w/W 만 막고,
    -f 스크립트 파일은 내용을 볼 수 없으므로 허용한다."""
    if lenient and sed_in_place(args):
        return False
    scripts = []
    pos = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            pos.extend(args[i + 1:])
            break
        if a.startswith("--"):
            base, eq, val = a.partition("=")
            if base in SED_LONG_FLAGS and not eq:
                i += 1
                continue
            if lenient and base in ("--file", "--line-length"):
                if base == "--file":
                    scripts.append("")  # 파일 스크립트는 내용을 볼 수 없다
                i += 1 if eq else 2
                continue
            if base == "--expression":
                if eq:
                    scripts.append(val)
                elif i + 1 < len(args):
                    i += 1
                    scripts.append(args[i])
                else:
                    return False
                i += 1
                continue
            if lenient:
                i += 1
                continue
            return False
        if is_short_cluster(a):
            body = a[1:]
            for k, ch in enumerate(body):
                if ch in SED_FLAG_OPTS:
                    continue
                if lenient and ch in "fl":
                    if not body[k + 1:]:
                        i += 1
                    if ch == "f":
                        scripts.append("")  # 파일 스크립트: 위치 인자를 스크립트로 보지 않는다
                    break
                if ch == "e":
                    val = body[k + 1:]
                    if not val:
                        if i + 1 >= len(args):
                            return False
                        i += 1
                        val = args[i]
                    scripts.append(val)
                    break
                return False  # -i -f -l -s 외 모르는 옵션
            i += 1
            continue
        pos.append(a)
        i += 1
    if not scripts:
        if not pos:
            return False
        scripts.append(pos[0])
    return all(sed_script_safe(sc, lenient) for sc in scripts)


AWK_KEYWORDS = {"print", "printf", "return", "getline", "in", "case", "do", "else"}


def _awk_slash_is_division(out):
    """지금까지 비운 텍스트 out 다음의 '/' 가 나눗셈인지.
    앞 토큰이 피연산자(영숫자·_·)·]·$·")이고 그 단어가 키워드가 아닐 때만 나눗셈으로 본다.
    나머지(키워드, 연산자, 줄 시작 등)는 모두 정규식 리터럴로 본다."""
    tail = "".join(out).rstrip(" \t")
    pc = tail[-1:]
    if not pc or not (pc.isalnum() or pc in "_)]$\""):
        return False
    m = re.search(r"[A-Za-z_][A-Za-z0-9_]*$", tail)
    if m and m.group(0) in AWK_KEYWORDS:
        return False
    return True


def _awk_strip(program):
    """문자열·정규식 리터럴과 주석을 비운 awk 프로그램. 해석할 수 없으면 None."""
    p = program.replace("\\\n", "")
    out = []
    i = 0
    n = len(p)
    while i < n:
        c = p[i]
        if c == '"':
            j = i + 1
            while j < n and p[j] != '"':
                j += 2 if p[j] == "\\" else 1
            if j >= n:
                return None
            out.append('""')
            i = j + 1
            continue
        if c == "#":
            j = p.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "/" and not _awk_slash_is_division(out):
            j = i + 1
            while j < n and p[j] != "/":
                if p[j] == "\\":
                    j += 2
                    continue
                if p[j] == "\n":
                    return None
                if p[j] == "[":
                    k = j + 1
                    if p[k:k + 1] == "^":
                        k += 1
                    if p[k:k + 1] == "]":
                        k += 1
                    close = p.find("]", k)
                    if close < 0:
                        return None
                    j = close + 1
                    continue
                j += 1
            if j >= n:
                return None
            out.append("//")
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def awk_program_safe(program):
    raw = program.replace("\\\n", "")
    # @ 와 system 은 리터럴 해석 오류에 기대지 않도록 원문에서 찾는다(문자열 안 오탐은 감수)
    if "@" in raw:
        return False  # gawk 간접 호출(@f()), @load, @include
    if re.search(r"\bsystem\b", raw):
        return False
    s = _awk_strip(program)
    if s is None:
        return False
    if re.search(r"(?<!\|)\|(?!\|)", s):
        return False  # print | "cmd", "cmd" | getline, |&
    for m in re.finditer(r"\bprintf?\b", s):
        depth = 0
        j = m.end()
        while j < len(s) and s[j] not in ";}\n":
            if s[j] == "(":
                depth += 1
            elif s[j] == ")":
                depth -= 1
            elif s[j] == ">" and depth <= 0:
                return False  # print > "file" (괄호 안 > 는 비교)
            j += 1
    return True


def no_mutation_awk(args):
    """-i inplace, -l 확장 로드는 막고, 인라인 프로그램이면 strict 와 같은 본문 검사를 한다.
    -f 스크립트 파일은 내용을 볼 수 없으므로 허용한다."""
    rest = list(args)
    while rest:
        a = rest.pop(0)
        base = a.split("=", 1)[0]
        if a in ("-i", "-l") or base in ("--include", "--load") or \
                (is_short_cluster(a) and a[1:2] in ("i", "l")):
            return False
        if a in ("-f", "-E", "--file", "--exec") or base in ("--file", "--exec") or \
                (is_short_cluster(a) and a[1:2] in ("f", "E")):
            return True  # 스크립트 파일
        if a == "--source":
            return bool(rest) and awk_program_safe(rest[0])
        if base == "--source":
            return awk_program_safe(a.split("=", 1)[1])
        if a in ("-F", "-v"):
            if rest:
                rest.pop(0)
            continue
        if a == "--":
            return not rest or awk_program_safe(rest[0])
        if a.startswith("-") and a != "-":
            continue
        return awk_program_safe(a)
    return True


def sort_ok(args):
    for a in args:
        if long_prefix_of(a, "--output") or long_prefix_of(a, "--compress-program"):
            return False
        if is_short_cluster(a) and "o" in a[1:]:
            return False
    return True


def perl_in_place(args):
    for a in args:
        if not is_short_cluster(a):
            if a.startswith("--"):
                continue
            return False  # 스크립트/인자 시작
        for ch in a[1:]:
            if ch == "i":
                return True
            if ch in "eEMmIdDxC0l":
                break
    return False


def strict_ok(name, args):
    if name in STRICT_SIMPLE:
        return True
    if name == "git":
        return strict_git(args)
    if name == "rg":
        return not any(a.split("=", 1)[0] in ("--pre", "--hostname-bin") for a in args)
    if name == "find":
        return not any(find_unsafe_option(a) for a in args)
    if name == "sed":
        return strict_sed(args)
    if name == "sort":
        return sort_ok(args)
    if name == "uniq":
        return len(positionals(args, {"-f", "-s", "-w"})) < 2
    if name == "tree":
        return not any((is_short_cluster(a) and "o" in a[1:]) or a.startswith("--o") for a in args)
    if name == "file":
        return not any(a == "-C" or long_prefix_of(a, "--compile", 5) for a in args)
    if name == "printf":
        return not (args and args[0].startswith("-v"))
    if name == "date":
        return not any((is_short_cluster(a) and "s" in a[1:]) or long_prefix_of(a, "--set", 4)
                       for a in args)
    return False


# ---------------------------------------------------------------------------
# no-mutation (차단 목록)
# ---------------------------------------------------------------------------

NM_BLOCKED = {"rm", "rmdir", "mv", "del", "erase", "shred", "truncate", "dd", "chmod", "chown",
              "unlink", "rd", "ren", "rename", "move", "ln"}
PKG_BLOCKED = {"install", "i", "in", "ins", "isntall", "add", "remove", "rm", "r", "un",
               "uninstall", "unlink", "publish", "link", "ln", "ci", "clean-install",
               "install-test", "it", "install-ci-test", "cit", "update", "up", "upgrade",
               "version", "prune", "dedupe", "ddp", "init", "create", "unpublish", "deprecate",
               "undeprecate", "set", "login", "logout", "adduser", "add-user"}
PKG_VALUE_OPTS = {"--prefix", "-C", "--dir", "--cwd", "--filter", "-F", "-w", "--workspace",
                  "--registry"}
CURL_VALUE = set("HuAebcDEKmrwxyYzCUQt")
HTTP_WRITE_METHODS = {"POST", "PUT", "DELETE", "PATCH"}
PS_MUTATING = re.compile(
    r"(?<![\w-])(Remove-Item|Move-Item|Rename-Item|Set-Content|Add-Content|Clear-Content|"
    r"Out-File|Copy-Item|New-Item|Set-ItemProperty|Remove-ItemProperty|Clear-Item|"
    r"rm|del|ri|mv|mi|move|ni|sc|ac|cp|cpi|copy|erase|rmdir|rd|ren|rni|clc)(?![\w-])", re.I)
GH_BLOCKED = {
    ("pr", "merge"), ("pr", "create"), ("pr", "close"), ("pr", "comment"), ("pr", "review"),
    ("pr", "edit"), ("pr", "checkout"), ("pr", "ready"), ("pr", "reopen"),
    ("issue", "create"), ("issue", "close"), ("issue", "comment"), ("issue", "edit"),
    ("issue", "delete"), ("issue", "reopen"), ("issue", "transfer"), ("issue", "lock"),
    ("release", "create"), ("release", "delete"), ("release", "edit"), ("release", "upload"),
    ("repo", "create"), ("repo", "delete"), ("repo", "fork"), ("repo", "clone"),
    ("repo", "edit"), ("repo", "rename"), ("repo", "archive"),
    ("workflow", "run"), ("workflow", "enable"), ("workflow", "disable"),
    ("run", "cancel"), ("run", "rerun"), ("run", "delete"),
    ("secret", "set"), ("secret", "delete"), ("variable", "set"), ("variable", "delete"),
    ("label", "create"), ("label", "delete"), ("label", "edit"),
    ("gist", "create"), ("gist", "delete"), ("gist", "edit"),
    ("extension", "install"), ("extension", "remove"), ("cache", "delete"),
    ("auth", "login"), ("auth", "logout"), ("pr", "update-branch"), ("pr", "revert"),
    ("repo", "sync")}
KUBECTL_BLOCKED = {"apply", "delete", "create", "patch", "replace", "edit", "scale", "set",
                   "label", "annotate", "exec", "cp", "drain", "cordon", "uncordon", "taint",
                   "run", "expose", "autoscale"}


def curl_blocked(args):
    i = 0
    while i < len(args):
        a = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if a.startswith("--"):
            base = a.split("=", 1)[0]
            if base == "--request":
                method = a.split("=", 1)[1] if "=" in a else nxt
                if method.upper() in HTTP_WRITE_METHODS:
                    return True
            if base.startswith("--data") or base in ("--form", "--form-string", "--upload-file",
                                                     "--output", "--remote-name",
                                                     "--remote-name-all", "--json",
                                                     "--output-dir", "--create-dirs"):
                return True
        elif is_short_cluster(a):
            for k, ch in enumerate(a[1:], start=1):
                if ch in "dFToO":
                    return True
                if ch == "X":
                    method = a[k + 1:] or nxt
                    if method.upper() in HTTP_WRITE_METHODS:
                        return True
                    break
                if ch in CURL_VALUE:
                    break
        i += 1
    return False


def wget_blocked(args):
    """wget 은 기본으로 파일을 쓰므로 표준출력(-O -)이나 --spider 일 때만 허용한다."""
    to_stdout = False
    for idx, a in enumerate(args):
        base = a.split("=", 1)[0]
        nxt = args[idx + 1] if idx + 1 < len(args) else ""
        if base in ("--post-data", "--post-file", "--body-data", "--body-file"):
            return True
        if base == "--method":
            method = a.split("=", 1)[1] if "=" in a else nxt
            if method.upper() in HTTP_WRITE_METHODS:
                return True
        if base == "--spider":
            to_stdout = True
        if a in ("-O-", "-qO-", "--output-document=-") or \
                (a in ("-O", "-qO", "--output-document") and idx + 1 < len(args) and args[idx + 1] == "-"):
            to_stdout = True
    return not to_stdout


def python_module(args):
    """python 인자에서 (-m 모듈 이름, 모듈 뒤 인자). -c 나 스크립트가 먼저 나오면 (None, [])."""
    idx = 0
    while idx < len(args):
        a = args[idx]
        if a.startswith("--"):
            idx += 1
            continue
        if not is_short_cluster(a):
            break
        body = a[1:]
        skip_next = False
        for k, ch in enumerate(body):
            if ch == "c":
                return None, []
            if ch == "m":
                if body[k + 1:]:
                    return body[k + 1:], args[idx + 1:]  # -mpip
                if idx + 1 < len(args):
                    return args[idx + 1], args[idx + 2:]
                return None, []
            if ch in "XW":  # -X utf8, -W ignore
                skip_next = not body[k + 1:]
                break
        idx += 2 if skip_next else 1
    return None, []


def gh_api_blocked(args):
    for idx, a in enumerate(args):
        nxt = args[idx + 1] if idx + 1 < len(args) else ""
        method = None
        if a == "-X" or a == "--method":
            method = nxt
        elif a.startswith("--method="):
            method = a.split("=", 1)[1]
        elif a.startswith("-X"):
            method = a[2:]
        if method is not None and method.upper() in HTTP_WRITE_METHODS:
            return True
        if a.startswith("-f") or a.startswith("-F") or a.split("=", 1)[0] in (
                "--field", "--raw-field", "--input"):
            return True
    return False


def no_mutation_ok(name, args):
    if name in NM_BLOCKED:
        return False
    if name == "git":
        return no_mutation_git(args)
    if name == "sed":
        return strict_sed(args, lenient=True)
    if name in ("awk", "gawk", "mawk", "nawk"):
        return no_mutation_awk(args)
    if name == "sort":
        return sort_ok(args)
    if name == "perl":
        return not perl_in_place(args)
    if name == "printf":
        return not (args and args[0].startswith("-v"))
    if name == "rsync":
        return not any(a.startswith("--delete") or a.startswith("--remove-source") for a in args)
    if name in ("helm",):
        return first_positional(args) not in ("install", "uninstall", "upgrade", "rollback",
                                              "delete", "del", "un")
    if name in ("terraform", "tofu"):
        p = positionals(args)
        if p[:1] in (["apply"], ["destroy"], ["import"], ["taint"], ["untaint"]):
            return False
        return not (p[:1] == ["state"] and p[1:2] in (["rm"], ["mv"], ["push"], ["replace-provider"]))
    if name in ("npm", "pnpm", "yarn", "bun"):
        p = positionals(args, PKG_VALUE_OPTS)
        if not p:
            return name != "yarn" or bool(args)  # 인자 없는 yarn 은 install
        sub = p[0]
        if name == "yarn" and sub == "global":
            return False
        if name == "yarn" and sub == "npm":
            return p[1:2] not in (["publish"], ["login"], ["logout"], ["tag"])
        if sub in ("dist-tag", "dist-tags", "owner", "author", "config", "c", "token") and \
                p[1:2] in (["add"], ["rm"], ["remove"], ["set"], ["delete"], ["create"],
                           ["revoke"], ["edit"]):
            return False
        if sub == "audit" and "fix" in p[1:]:
            return False
        if sub == "pkg" and p[1:2] in (["set"], ["delete"], ["fix"]):
            return False
        return sub not in PKG_BLOCKED
    if re.fullmatch(r"pip[0-9.]*", name):
        return first_positional(args) not in ("install", "uninstall")
    if name == "uv":
        p = positionals(args)
        if p[:1] in (["pip"], ["tool"]):
            return p[1:2] not in (["install"], ["uninstall"], ["sync"])
        return p[:1] not in (["add"], ["remove"], ["sync"], ["lock"])
    if name == "pipx":
        return first_positional(args) not in ("install", "uninstall", "inject")
    if name == "poetry":
        return first_positional(args) not in ("add", "remove", "install", "update", "lock")
    if re.fullmatch(r"python[0-9.]*|py", name):
        mod, rest = python_module(args)
        if mod == "ensurepip":
            return False
        if mod is not None and re.fullmatch(r"pip[0-9.]*", mod):
            return first_positional(rest) not in ("install", "uninstall")
        return True
    if name == "dotnet":
        p = positionals(args)
        if p[:1] in (["add"], ["remove"]):
            return False
        return not (p[:1] == ["tool"] and p[1:2] in (["install"], ["uninstall"], ["update"]))
    if name == "cargo":
        return first_positional(args) not in ("install", "uninstall", "publish", "yank", "add",
                                              "remove")
    if name == "go":
        p = positionals(args)
        if p[:1] in (["install"], ["get"]):
            return False
        if p[:1] == ["mod"] and p[1:2] in (["tidy"], ["vendor"], ["edit"], ["init"]):
            return p[1:2] == ["tidy"] and "-diff" in args
        return True
    if name == "gem":
        return first_positional(args) not in ("install", "uninstall", "push", "yank")
    if name in ("choco", "winget", "scoop"):
        return first_positional(args) not in ("install", "uninstall", "upgrade", "update", "remove")
    if name in ("docker", "docker-compose"):
        p = positionals(args, {"-H", "--host", "--context", "-c", "--config", "-l", "--log-level"})
        if name == "docker-compose":
            p = ["compose"] + p
        if p[:1] == ["container"] or p[:1] == ["image"]:
            p = p[1:]
        if p[:1] in (["push"], ["rm"], ["rmi"], ["stop"], ["kill"], ["exec"], ["restart"],
                     ["pause"], ["unpause"]):
            return False
        if p[:1] in (["run"], ["create"]) and any(
                a in ("-v", "--volume", "--mount") or a.startswith("--volume=")
                or a.startswith("--mount=") or (is_short_cluster(a) and "v" in a[1:]) for a in args):
            return False  # 호스트 경로 바인드 마운트
        if p[:1] == ["compose"] and any(x in ("down", "rm", "push") for x in p[1:]):
            return False
        if "prune" in p[:3] or (len(p) >= 2 and p[1] in ("rm", "remove")):
            return False
        return True
    if name == "kubectl":
        p = positionals(args, {"-n", "--namespace", "--context", "--kubeconfig"})
        if p[:1] == ["rollout"] and p[1:2] in (["restart"], ["undo"], ["pause"], ["resume"]):
            return False
        return not p or p[0] not in KUBECTL_BLOCKED
    if name == "gh":
        p = positionals(args, {"-R", "--repo"})
        if tuple(p[:2]) in GH_BLOCKED:
            return False
        if p[:1] == ["api"]:
            return not gh_api_blocked(args)
        return True
    if name == "curl":
        return not curl_blocked(args)
    if name == "wget":
        return not wget_blocked(args)
    if name == "tee":
        return all(a.lower() in ALLOWED_REDIRECT_TARGETS for a in positionals(args))
    if name in ("powershell", "pwsh"):
        text = " ".join(args)
        if any(a.lower() in ("-encodedcommand", "-enc", "-e", "-ec") for a in args):
            return False
        cleaned = re.sub(r"\d?>&\d|\d?>\s*\$null", " ", text, flags=re.I)
        return not PS_MUTATING.search(text) and ">" not in cleaned
    return True


# ---------------------------------------------------------------------------
# 검사 진입점
# ---------------------------------------------------------------------------

def check_find_no_mutation(args, depth, raw):
    if any(a == "-delete" or a == "-fls" or a.startswith("-fprint") for a in args):
        raise Blocked(raw)
    i = 0
    while i < len(args):
        if args[i] in ("-exec", "-execdir", "-ok", "-okdir"):
            j = i + 1
            inner = []
            while j < len(args) and args[j] not in (";", "+"):
                inner.append(args[j])
                j += 1
            check_tokens(inner, "no-mutation", depth + 1, raw)
            i = j
        i += 1


def check_tokens(tokens, mode, depth, raw):
    if depth > MAX_DEPTH:
        raise Blocked(raw)
    while tokens:
        t = tokens[0]
        if t in LEADING_KEYWORDS:
            tokens = tokens[1:]
        elif ASSIGN_RE.match(t):
            if not env_assign_ok(t, mode):
                raise Blocked(raw)
            tokens = tokens[1:]
        else:
            break
    if not tokens or tokens[0] in NOOP_KEYWORDS:
        return
    head = tokens[0]
    name = cmd_name(head)
    args = tokens[1:]

    if is_dynamic(head) or any(ch.isspace() for ch in head):
        raise Blocked(raw)
    if mode == "strict" and (name in AWK_NAMES or (name == "busybox" and args[:1] == ["awk"])):
        raise Blocked(raw + AWK_HINT)  # 정규식/나눗셈 휴리스틱 우회가 있어 strict 는 awk 를 통째로 막는다
    if mode == "strict" and head != name:
        raise Blocked(raw)  # strict 는 경로·.exe·대문자 없이 정확한 이름만 허용
    if mode == "strict" and name == "find":
        for k, a in enumerate(args[:-1]):
            if a in ("-exec", "-execdir", "-ok", "-okdir") and cmd_name(args[k + 1]) in AWK_NAMES:
                raise Blocked(raw + AWK_HINT)
    if name in ("cd", "pushd", "popd", "for"):
        return

    if name in WRAPPERS:
        if mode == "strict" and name not in STRICT_WRAPPERS:
            raise Blocked(raw)
        inner = unwrap(name, args)
        if name == "xargs" and mode == "strict":
            iname = inner[0] if inner else "echo"
            if cmd_name(iname) in AWK_NAMES:
                raise Blocked(raw + AWK_HINT)
            if iname not in XARGS_SAFE or (iname == "rg" and "--" not in inner):
                raise Blocked(raw)
        check_tokens(inner, mode, depth + 1, raw)
        return
    if name in SHELLS:
        script = shell_script_arg(args)
        if script is not None:
            check_string(script, mode, depth + 1)
            return
        if mode == "strict" or shell_reads_stdin(args):
            raise Blocked(raw)  # echo cmd | bash, bash <<EOF, sh -s, sh < x.sh
        return
    if name == "eval":
        check_string(" ".join(args), mode, depth + 1)
        return
    if name == "cmd":
        idx = next((k for k, a in enumerate(args) if a.lower() in ("/c", "/k")), None)
        if idx is not None:
            check_string(" ".join(args[idx + 1:]), mode, depth + 1)
            return
        if mode == "strict":
            raise Blocked(raw)
        return

    if mode == "no-mutation":
        if name in ("export", "declare", "typeset", "local", "readonly"):
            for a in args:
                if ASSIGN_RE.match(a) and not env_assign_ok(a, mode):
                    raise Blocked(raw)
            return
        if name == "find":
            check_find_no_mutation(args, depth, raw)
            return
        if name in ("uv", "poetry", "pipenv") and first_positional(args) == "run":
            idx = args.index("run")
            inner = list(args[idx + 1:])
            value_opts = {"--with", "--python", "-p", "--env-file", "--project", "--directory",
                          "--extra", "--group", "--package", "--with-requirements", "--index"}
            while inner and inner[0].startswith("-"):
                inner = inner[2:] if inner[0] in value_opts else inner[1:]
            check_tokens(inner, mode, depth + 1, raw)
            return

    ok = strict_ok(name, args) if mode == "strict" else no_mutation_ok(name, args)
    if not ok:
        raise Blocked(raw)


def check_string(command, mode, depth=0):
    if depth > MAX_DEPTH:
        raise Blocked(command.strip())
    try:
        segments, subs = scan(command)
    except ValueError:
        raise Blocked(command.strip())
    for inner in subs:
        check_string(inner, mode, depth + 1)
    for seg in segments:
        if seg.bad_redirect:
            raise Blocked(seg.raw)
        if mode == "strict" and (seg.has_subst or seg.has_expansion):
            raise Blocked(seg.raw)
        try:
            tokens = shlex.split(seg.text, posix=True)
        except ValueError:
            raise Blocked(seg.raw)
        check_tokens(tokens, mode, depth, seg.raw)


def evaluate(command, mode):
    """막아야 하면 보고할 세그먼트 문자열, 허용이면 None."""
    try:
        check_string(command, mode)
    except Blocked as e:
        return e.segment or command.strip()
    except Exception:
        return command.strip()
    return None


def block(reason):
    sys.stderr.buffer.write((MSG + reason + "\n").encode("utf-8"))
    sys.stderr.flush()
    return 2


def main(argv):
    mode = None
    if len(argv) == 2 and argv[0] == "--mode":
        mode = argv[1]
    elif len(argv) == 1 and argv[0].startswith("--mode="):
        mode = argv[0].split("=", 1)[1]
    if mode not in ("strict", "no-mutation"):
        return block("(hook 설정 오류: --mode strict|no-mutation 필요)")

    try:
        data = json.loads(sys.stdin.buffer.read().decode("utf-8"))
        command = data["tool_input"]["command"]
    except Exception:
        return block("(hook 입력을 해석할 수 없음)")
    if not isinstance(command, str) or not command.strip():
        return block("(명령이 비어 있음)")

    reason = evaluate(command, mode)
    if reason is not None:
        return block(reason)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
