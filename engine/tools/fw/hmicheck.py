#!/usr/bin/env python3
"""
hmicheck.py - what the hook and carplayd need from the car's screen software,
checked against one lsd.jxe on its own (no other firmware to compare with).

    hmicheck.py lsd.jxe [report.txt]      exit 0: no NO item, 1: a NO item

fwcheck.py compares a firmware with S1054; this one answers two things
fwcheck cannot:
  - without any reference files: does every class, field and method the hook
    reaches by name exist (REQS below, from java/src/mibcp)?
  - numbers written into carplayd that no comparison looked at:
      display contexts  CPC_CTX_CAMERA 3 must be the rear-view camera, and
                        context 250 / displayable 99 must be unused
      audio labels      20 / 112 / 113 / 117 must mean what carplayd thinks

Results: OK, CHECK (a person must look), NO (does not fit as it is). Only what
lsd.jxe itself says is judged. It can NOT show: the RCC's audio table, native
programs that use the display manager, key codes, and what the real camera
does - those stay "not checked" until the car.

The file is only read. Run on untrusted files with python3 -I.
"""
import os
import re
import struct
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import j9rom  # noqa: E402

DC = "org/dsi/ifc/displaymanagement/DisplayContext"
DISP_CONST = "org/dsi/ifc/displaymanagement/Constants"
AUDIO_CONST = "org/dsi/ifc/audio/Constants"
CTRL_C = os.path.join(ROOT, "src", "carplay_ctl.c")
CARPLAYD_CTX, CARPLAYD_DISPLAYABLE = 250, 99    # supervisor.sh -o 250, carplayd -i 99

# label -> what its name in audio.Constants must contain (docs/HMI_HOOK.md, "Audio labels")
LABELS = {20: "MEDIA_MFP", 117: "TTS_NAV", 112: "TTS_SDS", 113: "SPEECH_INPUT"}

M = "de/vw/mib/"
BAP = M + "bap/"
IMG = M + "graphics/image/"
# (what is lost, class or "prefix/*", members) - "name" a field, "name()" a method.
# A prefix means: at least one class below it has all of these members (the hook
# finds it by walking the objects). Members may be inherited.
SCREEN, TILE, CLUSTER = "touch and keys", "MENU tile", "cluster texts"
REQS = [
    (SCREEN, "de/esolutions/fw/dsi/base/AbstractProvider", ["dispatcher"]),
    (SCREEN, "de/esolutions/fw/dsi/base/AbstractDispatcher", ["confirmedListeners", "unconfirmedListeners"]),
    (SCREEN, "de/esolutions/fw/dsi/base/ListenerMap", ["attribute2listeners"]),
    (SCREEN, M + "*", ["updateKey()", "updateGesture()", "updateEncoder()"]),
    (TILE, "generated/de/vw/mib/datapool/nontarget/ModelDataPoolIds", ["TESTMODE_MIRRORLINK"]),
    (TILE, "generated/de/vw/mib/event/nontarget/EventMap",
     ["EID_MENU_DESKTOP_FLOWLIST_LIST_ITEM_MIRROR_LINK_BUTTON_RELEASED"]),
    (TILE, M + "view/internal/ServiceManager", ["viewEventDispatcher"]),
    (TILE, M + "datapool/internal/ServiceManager", ["eventDispatcher"]),
    (TILE, M + "event/dispatcher/DatapoolEventDispatcher", ["createAndSubmitDatapoolUpdateEvent()"]),
    (TILE, M + "lsctng/internal/ServiceManager", ["i18nGuiUpdater"]),
    (TILE, M + "*", ["currentLanguage", "registeredViews"]),
    (TILE, M + "*", ["rawI18nTable", "literals", "arrays", "id"]),
    (TILE, M + "datapool/I18nListener", ["updateI18n()"]),
    (TILE, M + "widgets/internal/ServiceManager", ["imageManager"]),
    (TILE, IMG + "internal/ServiceManager", ["configurationManager"]),
    (TILE, M + "*", ["getCurrentSkinId()", "getSkinPath()"]),
    (TILE, IMG + "internal/CachingImageManager", ["skinImageCache", "hcb", "calculateHashCode()"]),
    (TILE, IMG + "BufferImage", ["reference()", "getId()", "getWidth()", "getHeight()", "getFormat()", "getReferenceCount()"]),
    (TILE, M + "cache/Cacheable", []),
    (CLUSTER, M + "asl/internal/bap/ServiceManager", ["serviceManager", "bapDispatcher"]),
    (CLUSTER, BAP + "internal/dispatcher/BAPDispatcherTarget", ["theBAPLogicalControlUnits"]),
    (CLUSTER, BAP + "*", ["dequeueBAPEntity()", "setCurrentStationInfo()"]),
    (CLUSTER, BAP + "*", ["dequeueBAPEntity()", "setActiveSource()"]),
    (CLUSTER, BAP + "*", ["dequeueBAPEntity()", "setActiveSourceName()"]),
    (CLUSTER, BAP + "*", ["dequeueBAPEntity()", "setCallstate()"]),
    (CLUSTER, BAP + "*", ["dequeueBAPEntity()", "setCallInfo()"]),
    (CLUSTER, BAP + "*", ["primaryInformation", "pi_Type", "pi_Id", "secondaryInformation", "si_Type",
                          "tertiaryInformation", "ti_Type", "quaternaryInformation", "qi_Type"]),
    (CLUSTER, BAP + "*", ["sourceType"]),
    (CLUSTER, BAP + "*", ["sourceName"]),
    (CLUSTER, BAP + "*", ["callState0", "callType0"]),
    (CLUSTER, BAP + "*", ["pbName0", "telNumber0", "category0"]),
    (CLUSTER, BAP + "datatypes/BAPString", ["content", "setContent()"]),
    (CLUSTER, BAP + "internal/datapool/AbstractBAPDataPool", ["dataPool"]),
    (CLUSTER, BAP + "internal/datapool/BAPDataPoolValueAdapter", ["getLastValidValue()"]),
]


class Hmi:
    """the classes of an lsd.jxe, read when needed"""

    def __init__(self, data):
        self.r = j9rom.Rom(data)
        self.at, self.cache = {}, {}
        toc = self.r.srp(20)
        for i in range(self.r.u32(12)):
            n = self.r.str_ref(toc + 8 * i)
            if n:
                self.at[n] = self.r.srp(toc + 8 * i + 4)

    def get(self, name):
        if name not in self.at:
            return None
        if name not in self.cache:
            self.cache[name] = j9rom.read_class(self.r, name, self.at[name])
        return self.cache[name]

    def members(self, name):
        """fields "x" and methods "x()" of a class and everything it extends/implements"""
        out, todo, seen = set(), [name], set()
        while todo:
            n = todo.pop()
            c = None if n in seen else self.get(n)
            seen.add(n)
            if c:
                out.update(f[0] for f in c["fields"])
                out.update("%s()" % m.name for m in c["methods"])
                todo += [x for x in [c["super"]] + c["interfaces"] if x]
        return out

    def consts(self, name):
        c = self.get(name)
        return {f[0]: _signed(f[3]) for f in c["fields"] if f[3] is not None} if c else {}


def _signed(v):
    return v - (1 << 32) if v >> 31 else v


# ---- numbers from bytecode ---------------------------------------------------
# how many values a plain opcode takes and leaves; anything not listed: we no
# longer know the stack (it is emptied, results become "?" - never a guess)
SIMPLE = {0x00: (0, 0), 0x01: (0, 1), 0x57: (1, 0), 0x99: (1, 0), 0x9a: (1, 0), 0xc6: (1, 0), 0xc7: (1, 0),
          0x9f: (2, 0), 0xa0: (2, 0), 0xa1: (2, 0), 0xa2: (2, 0), 0xa3: (2, 0), 0xa4: (2, 0), 0x32: (2, 1), 0x2e: (2, 1),
          0x53: (3, 0), 0xbb: (0, 1), 0xbd: (1, 1), 0xbe: (1, 1), 0xb3: (1, 0), 0xb5: (2, 0), 0xb2: (0, 1), 0xb4: (1, 1),
          0xc1: (1, 1), 0xc0: (1, 1), 0x60: (2, 1), 0x64: (2, 1)}
UNKNOWN = "?"


def _args(sig):
    """number of arguments, returns a value (long/double count as unknown: None)"""
    a, ret = sig[1:].split(")")
    a = re.sub(r"\[+(L[^;]+;|.)", "A", a)
    a = re.sub(r"L[^;]+;", "A", a)
    return (None, None) if set(a + ret[0]) & set("JD") else (len(a), ret != "V")


def display_contexts(m, pool):
    """[(context number, [displayables])] of every new DisplayContext(int, int[]) in a
    method; "?" for a number that is not a plain constant"""
    st, out, loc, code, i = [], [], {}, m.code, 0
    joins = set()        # where jumps land: values from before may differ by path, so none is trusted
    while i < len(code):
        if code[i] in j9rom.BRANCH and i + 2 < len(code):
            joins.add(i + struct.unpack_from("<h", code, i + 1)[0])
        i += j9rom.insn_size(code, i)
    i = 0

    def pop():
        return st.pop() if st else UNKNOWN
    while i < len(code):
        op, n = code[i], j9rom.insn_size(code, i)
        if i in joins:
            st, loc = [], {}
        if op in j9rom.CP_U16 or op == 0xe7 or op in j9rom.CP_U8:
            at = i + 3 if op == 0xe7 else i + 1
            idx = code[at] if op in j9rom.CP_U8 else code[at] | (code[at + 1] << 8 if at + 1 < len(code) else 0)
            c = pool[idx] if idx < len(pool) else (None, None)
        if 0x02 <= op <= 0x08:
            st.append(op - 3)
        elif op == 0x10:
            st.append(struct.unpack_from("<b", code, i + 1)[0])
        elif op == 0x11:
            st.append(struct.unpack_from("<h", code, i + 1)[0])
        elif op in (0x12, 0x13):
            st.append(_signed(c[1]) if c[0] == "int" else UNKNOWN)
        elif op == 0xbc:                      # newarray: ours only when it is int[] of a known size
            size = pop()
            st.append([0] * size if code[i + 1] == 10 and isinstance(size, int) and 0 <= size < 256 else UNKNOWN)
        elif op == 0x59:
            v = pop()
            st += [v, v]
        elif op == 0x4f:                      # iastore
            v, k, a = pop(), pop(), pop()
            if isinstance(a, list):
                if isinstance(k, int) and 0 <= k < len(a):
                    a[k] = v
                else:
                    a[:] = [UNKNOWN] * len(a)
        elif op in (0x15, 0x19):
            st.append(loc.get(code[i + 1], UNKNOWN))
        elif 0x1a <= op <= 0x1d or 0x2a <= op <= 0x2d:
            st.append(loc.get((op - 0x1a) % 16, UNKNOWN))
        elif op in (0x36, 0x3a):
            loc[code[i + 1]] = pop()
        elif 0x3b <= op <= 0x3e or 0x4b <= op <= 0x4e:
            loc[(op - 0x3b) % 16] = pop()
        elif op in (0xb6, 0xb7, 0xb8, 0xb9, 0xe7) and c[0] == "ref":
            cls, name, sig = c[1]
            k, ret = _args(sig)
            if k is None:
                st = []
            else:
                a = [pop() for _ in range(k)][::-1]
                if cls == DC and name == "<init>" and sig == "(I[I)V":
                    out.append((a[0], list(a[1]) if isinstance(a[1], list) else UNKNOWN))
                for v in a:                   # somebody else may write into an array handed on
                    if isinstance(v, list) and cls != DC:
                        v[:] = [UNKNOWN] * len(v)
                if op != 0xb8:
                    pop()
                if ret:
                    st.append(UNKNOWN)
        elif op in SIMPLE:
            take, give = SIMPLE[op]
            for _ in range(take):
                pop()
            st += [UNKNOWN] * give
        else:
            # a jump or an opcode we do not follow: nothing before it is trusted
            st, loc = [], {}
        i += n
    return out


def all_contexts(h):
    """every DisplayContext the HMI makes: [(class.method, number, displayables)]"""
    needle, out = ("ref", (DC, "<init>", "(I[I)V")), []
    for name in sorted(h.at):
        try:
            c = h.get(name) if name in h.cache else j9rom.read_class(h.r, name, h.at[name])
        except (struct.error, IndexError, TypeError):
            continue
        if needle not in c["pool"] or name.startswith("org/dsi/"):
            continue
        for m in c["methods"]:
            out += [("%s.%s" % (name, m.name), n, d) for n, d in display_contexts(m, c["pool"])]
    return out


def camera_constant():
    """CPC_CTX_CAMERA as carplayd has it now"""
    return int(re.search(r"#define CPC_CTX_CAMERA (\d+)", open(CTRL_C).read()).group(1))


# ---- the checks: [(state, area, text)] ----------------------------------------

def check_contexts(h):
    out, cam = [], camera_constant()
    names = {v: k[len("DISPLAYABLE_"):] for k, v in h.consts(DISP_CONST).items() if k.startswith("DISPLAYABLE_")}
    rear = next((v for v, k in names.items() if k == "REAR_VIEW_CAM"), None)
    ctx = all_contexts(h)

    def show(d):
        return d if d == UNKNOWN else " + ".join("%s %s" % (x, names.get(x, "(no name)")) for x in d)
    rows = ["%s: context %s = %s" % (w, n, show(d)) for w, n, d in ctx]
    if rear is None:
        out.append(("NO", "rear camera", "DISPLAYABLE_REAR_VIEW_CAM is not in %s: camera context unknown" % DISP_CONST))
    elif not ctx:
        out.append(("CHECK", "rear camera", "no DisplayContext found: read the display management classes by hand"))
    else:
        unread = [1 for _, n, d in ctx if n == UNKNOWN or d == UNKNOWN or UNKNOWN in d]
        has = sorted({n for _, n, d in ctx if d != UNKNOWN and rear in d and n != UNKNOWN})
        other = sorted({n for _, n, d in ctx if d != UNKNOWN and n != UNKNOWN and rear not in d
                        and any(re.search(r"CAM|FBAS", names.get(x, "")) for x in d if x != UNKNOWN)})
        at_cam = [d for _, n, d in ctx if n == cam]
        if unread:
            out.append(("CHECK", "rear camera", "%d context(s) with numbers this tool cannot read: look at them by hand" % len(unread)))
        if has == [cam] and all(d != UNKNOWN and rear in d for d in at_cam):
            out.append(("OK", "rear camera", "context %d = rear-view camera (displayable %d), as carplayd has it" % (cam, rear)))
        elif has:
            out.append(("NO", "rear camera", "the camera is in context(s) %s, carplayd has only %d"
                        % (", ".join(map(str, has)), cam)))
        elif not unread:
            out.append(("NO", "rear camera", "no context shows the rear-view camera"))
        if other:
            out.append(("CHECK", "rear camera", "other camera / analogue video contexts: %s - does the camera use one of them?"
                        % ", ".join(map(str, other))))
    used = [n for _, n, d in ctx if n == CARPLAYD_CTX or (d != UNKNOWN and CARPLAYD_DISPLAYABLE in d)]
    named = names.get(CARPLAYD_DISPLAYABLE)
    if used or named:
        out.append(("NO", "own screen", "context %d or displayable %d is taken%s"
                    % (CARPLAYD_CTX, CARPLAYD_DISPLAYABLE, " (%s)" % named if named else "")))
    elif ctx:
        out.append(("OK", "own screen", "context %d and displayable %d are not used by the HMI" % (CARPLAYD_CTX, CARPLAYD_DISPLAYABLE)))
    else:
        out.append(("CHECK", "own screen", "no DisplayContext found: whether context %d is free is not known" % CARPLAYD_CTX))
    return out, rows


def check_labels(h):
    k = h.consts(AUDIO_CONST)
    out = []
    for v, want in LABELS.items():
        got = sorted(n for n, x in k.items() if x == v and n.startswith("CL_"))
        out.append(("OK" if any(want in n for n in got) else "NO", "audio label",
                    "%d = %s%s" % (v, ", ".join(got) or "(none)", "" if any(want in n for n in got) else ", expected ..%s.." % want)))
    return out


def check_names(h):
    out = []
    memo = {}
    for lost, cls, want in REQS:
        if cls.endswith("*"):
            found = None
            for n in sorted(x for x in h.at if x.startswith(cls[:-1])):
                if n not in memo:
                    try:
                        c = h.get(n)
                        memo[n] = {f[0] for f in c["fields"]} | {"%s()" % m.name for m in c["methods"]}
                    except (struct.error, IndexError, TypeError):
                        memo[n] = set()
                if memo[n] & set(want) and set(want) <= h.members(n):
                    found = n
                    break
            if not found:
                out.append(("NO", lost, "no class in %s has %s" % (cls, ", ".join(want))))
        elif cls not in h.at:
            out.append(("NO", lost, "%s is missing" % cls))
        else:
            gone = [w for w in want if w not in h.members(cls)]
            if gone:
                out.append(("NO", lost, "%s has no %s" % (cls, ", ".join(gone))))
    for lost in (SCREEN, TILE, CLUSTER):
        if not any(x[1] == lost for x in out):
            out.append(("OK", lost, "every class, field and method the hook looks up by name is there (%d look-ups)"
                        % sum(1 for q in REQS if q[0] == lost)))
    return out


def check(jxe):
    """(items, context rows) for fwcheck.py and the command line"""
    h = Hmi(zipfile.ZipFile(jxe).read("rom.classes"))
    items, rows = check_contexts(h)
    return items + check_labels(h) + check_names(h), rows


def report(items, rows):
    out = ["%-6s %-14s %s" % x for x in items]
    out += ["", "Display contexts the HMI declares:"] + (["  " + r for r in rows] or ["  (none found)"])
    out += ["", "Not checked here (lsd.jxe does not say): the RCC's audio table, native programs' use of the",
            "display manager, steering-wheel and panel key codes, the real camera. Same names do not",
            "prove the same behaviour."]
    return "\n".join(out) + "\n"


def main():
    if len(sys.argv) not in (2, 3):
        print(__doc__)
        sys.exit(2)
    items, rows = check(sys.argv[1])
    txt = report(items, rows)
    print(txt, end="")
    if len(sys.argv) == 3:
        with open(sys.argv[2], "w") as f:
            f.write(txt)
    sys.exit(1 if any(x[0] == "NO" for x in items) else 0)


if __name__ == "__main__":
    main()
