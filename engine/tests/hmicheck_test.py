#!/usr/bin/env python3
"""
hmicheck_test.py - tools/fw/hmicheck.py against small made-up lsd.jxe images
(no Volkswagen file: the classes are written here, in the layout j9rom.py
reads). Shows that a wrong camera context, a taken context 250, moved audio
labels and missing classes are each reported, and that a number the tool
cannot follow is never called OK.
"""
import io
import os
import struct
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools", "fw"))
import hmicheck as hc  # noqa: E402

bad = 0


def check(what, ok, more=""):
    global bad
    print("%s %s%s" % ("PASS" if ok else "FAIL", what, "" if ok else "  " + str(more)))
    bad += not ok


def jxe(classes):
    """classes: {name: {"consts": {}, "fields": [], "methods": {name+sig: code}, "super":, "pool": []}}"""
    d, fix, strings = bytearray(), [], {}

    def u32(v):
        d.extend(struct.pack("<I", v & 0xffffffff))

    def ref(s):                               # an SRP to a string, filled in at the end
        fix.append((len(d), s))
        u32(0)
    for v in (0, 0, 0, len(classes), 0, 0, 0, 0, 0, 0):
        u32(v)
    toc = len(d)
    struct.pack_into("<i", d, 20, toc - 20)
    d.extend(bytes(8 * len(classes)))
    for i, (name, c) in enumerate(classes.items()):
        base = len(d)
        fix.append((toc + 8 * i, name))
        struct.pack_into("<i", d, toc + 8 * i + 4, base - (toc + 8 * i + 4))
        d.extend(bytes(104))
        if c.get("super"):
            fix.append((base + 12, c["super"]))
        pool = c.get("pool", [])
        struct.pack_into("<I", d, base + 56, len(pool))
        nas = []
        for e in pool:
            if e[0] == "int":
                u32(e[1]), u32(0)
            elif e[0] == "class":
                ref(e[1]), u32(2)
            else:
                u32(e[1])
                nas.append((len(d), e[2], e[3]))
                u32(0)
        for at, n, s in nas:
            struct.pack_into("<i", d, at, len(d) - at)
            ref(n), ref(s)
        ms = c.get("methods", {})
        struct.pack_into("<I", d, base + 28, len(ms))
        struct.pack_into("<i", d, base + 32, len(d) - base - 32)
        for sig, code in ms.items():
            k = sig.index("(")
            code = code + bytes(-len(code) % 4)
            ref(sig[:k]), ref(sig[k:]), u32(1)
            d.extend(struct.pack("<HHBBBB", 9, len(code) // 4, 0, 0, 1, 9))
            d.extend(code)
        fs = [(f, None) for f in c.get("fields", [])] + list(c.get("consts", {}).items())
        struct.pack_into("<I", d, base + 36, len(fs))
        struct.pack_into("<i", d, base + 40, len(d) - base - 40)
        for f, v in fs:
            ref(f), ref("I"), u32(8 if v is None else 0x400008)
            if v is not None:
                u32(v)
    for at, s in fix:
        if s not in strings:
            d.extend(bytes(len(d) % 2))
            strings[s] = len(d)
            b = s.encode()
            d.extend(struct.pack("<H", len(b)) + b)
        struct.pack_into("<i", d, at, strings[s] - at)
    f = tempfile.NamedTemporaryFile(suffix=".jxe", delete=False)
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("rom.classes", bytes(d))
    f.write(b.getvalue())
    f.close()
    return f.name


POOL = [("class", hc.DC), ("ref", 0, "<init>", "(I[I)V"), ("int", 250), ("ref", 0, "other", "()I")]


def push(v):
    return bytes([0x12, 2]) if v == 250 else bytes([0x10, v])


def new_context(n, disp):
    """the bytecode javac makes for new DisplayContext(n, new int[] {...})"""
    c = b"\xbb\x00\x00\x59" + (n if isinstance(n, bytes) else push(n)) + push(len(disp)) + b"\xbc\x0a"
    for k, v in enumerate(disp):
        c += b"\x59" + push(k) + push(v) + b"\x4f"
    return c + b"\xb7\x01\x00\x57"


def hmi(contexts, disp=None, labels=None, drop=(), code=None):
    names = {"HMI": 16, "REAR_VIEW_CAM": 17, "MAPVIEWER": 19, "FBAS_1": 40, "MIRRORLINK": 56}
    names.update(disp or {})
    lab = {"CL_ENT_AMP_MEDIA_MFP": 20, "CL_ANN_AMP_TTS_NAV": 117, "CL_ANN_AMP_TTS_SDS": 112,
           "CL_SYS_AMP_TTS_SDS_SPEECH_INPUT": 113}
    lab.update(labels or {})
    cl = {hc.DISP_CONST: {"consts": {"DISPLAYABLE_" + k: v for k, v in names.items()}},
          hc.AUDIO_CONST: {"consts": lab}, hc.DC: {},
          "de/vw/mib/asl/Display": {"pool": POOL, "methods": {
              "declare()V": (code or b"".join(new_context(*c) for c in contexts)) + b"\xb1"}}}
    for k, (_, cls, want) in enumerate(hc.REQS):      # everything the hook looks up, half of it inherited
        name = cls[:-1] + "gen/C%d" % k if cls.endswith("*") else cls
        body = {"fields": [w for w in want if not w.endswith("()")],
                "methods": {w + "V": b"\xb1" for w in want if w.endswith("()")}}
        if k % 2:
            cl[name + "Base"] = {"fields": body["fields"], "methods": {}}
            body = {"fields": [], "methods": body["methods"], "super": name + "Base"}
        if name in cl:
            cl[name]["fields"] = cl[name].get("fields", []) + body["fields"]
        else:
            cl[name] = body
    for x in drop:
        del cl[x]
    p = jxe(cl)
    try:
        items, rows = hc.check(p)
    finally:
        os.unlink(p)
    return items, rows


def states(items, area):
    return [x[0] for x in items if x[1] == area]


EU = [(0, [16]), (1, [16, 19]), (3, [16, 17]), (17, [16, 56])]
it, rows = hmi(EU)
check("a unit like S1054: every item OK", all(x[0] == "OK" for x in it), it)
check("the contexts are listed with their names", any("context 3 = 16 HMI + 17 REAR_VIEW_CAM" in r for r in rows), rows)

it, _ = hmi([(0, [16]), (3, [16, 19]), (5, [16, 17])])
check("camera in context 5: NO", states(it, "rear camera") == ["NO"] and "context(s) 5" in str(it), it)
it, _ = hmi(EU + [(6, [16, 17])])
check("camera in contexts 3 and 6: NO", states(it, "rear camera") == ["NO"], it)
it, _ = hmi([(0, [16]), (1, [16, 19])])
check("no camera context at all: NO", states(it, "rear camera") == ["NO"], it)
it, _ = hmi(EU + [(9, [16, 40])])
check("an analogue video context as well: a CHECK", states(it, "rear camera") == ["OK", "CHECK"], it)
it, _ = hmi(EU, disp={"REAR_VIEW_CAM": 18})
check("camera displayable moved (3 shows something else): NO", states(it, "rear camera") == ["NO"], it)

it, _ = hmi(EU + [(250, [16, 40])])
check("context 250 taken: NO", states(it, "own screen") == ["NO"], it)
it, _ = hmi(EU + [(8, [16, 99])])
check("displayable 99 used: NO", states(it, "own screen") == ["NO"], it)
it, _ = hmi(EU, disp={"JP_TV": 99})
check("displayable 99 has a name: NO", states(it, "own screen") == ["NO"], it)

it, _ = hmi(EU + [(b"\x2a\xb6\x03\x00", [16, 17])])
check("a context number from a call: not readable, a CHECK", "CHECK" in states(it, "rear camera"), it)
# int n = 3; if (x) n = 4; new DisplayContext(n, {16, 17}): 3 or 4 is not known
branch = push(3) + b"\x3c" + b"\x1c\x99\x06\x00" + push(4) + b"\x3c" + new_context(b"\x1b", [16, 17])
it, _ = hmi(EU, code=branch)
check("a number that depends on a condition is never OK", states(it, "rear camera") == ["CHECK"], it)
it, _ = hmi([])
check("no contexts found: CHECK, not OK", states(it, "rear camera") == ["CHECK"] == states(it, "own screen"), it)

it, _ = hmi(EU, labels={"CL_ANN_AMP_TTS_NAV": 118, "CL_ENT_AMP_ETC": 117})
check("label 117 means something else: NO", states(it, "audio label").count("NO") == 1 and "CL_ENT_AMP_ETC" in str(it), it)
it, _ = hmi(EU, drop=["generated/de/vw/mib/event/nontarget/EventMap"])
check("a missing class: NO for the tile, the rest OK",
      states(it, hc.TILE) == ["NO"] and states(it, hc.SCREEN) == states(it, hc.CLUSTER) == ["OK"], it)

print("hmicheck: %s" % ("ALL TESTS PASSED" if not bad else "%d FAILED" % bad))
sys.exit(bad != 0)
