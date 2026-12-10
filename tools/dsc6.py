#!/usr/bin/env python3
# Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
# Source available, see LICENSE: read only, no copying or changing without permission.
# tiny reader for old (iOS 5/6, armv7/armv7s) dyld_shared_cache files
# usage:
#   dsc6.py CACHE images [filter]
#   dsc6.py CACHE strings IMAGE [regex]
#   dsc6.py CACHE syms IMAGE [regex]
#   dsc6.py CACHE fn SYMBOL [IMAGE]       disasm + resolved strings/selectors
#   dsc6.py CACHE xref IMAGE STRING       functions in IMAGE that use STRING
import mmap, re, struct, sys

class Cache:
    def __init__(s, path):
        s.path = path
        f = open(path, 'rb')
        s.m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        m = s.m
        assert m[:7] == b'dyld_v1', m[:16]
        mo, mc, io, ic = struct.unpack_from('<4I', m, 16)
        s.maps = [struct.unpack_from('<3Q', m, mo + i * 32) for i in range(mc)]
        s.images = []
        for i in range(ic):
            addr, _, _, po, _ = struct.unpack_from('<3Q2I', m, io + i * 32)
            s.images.append((addr, s.cstr_off(po)))
        # local symbols fields only exist when the header is long enough (iOS 6+, not iOS 5)
        lso, lss = struct.unpack_from('<2Q', m, 0x48) if mo >= 0x58 else (0, 0)
        s.lso = lso if lss and lso + 24 <= len(m) else 0
        s._segs = {}
        s._syms = None
        s._strsec = None

    def cstr_off(s, o):
        e = s.m.find(b'\0', o)
        return s.m[o:e].decode('utf-8', 'replace')

    def off(s, a):
        for addr, size, fo in s.maps:
            if addr <= a < addr + size:
                return a - addr + fo
        return None

    def u32(s, a):
        o = s.off(a)
        return None if o is None else struct.unpack_from('<I', s.m, o)[0]

    def cstr(s, a):
        o = s.off(a)
        return None if o is None else s.cstr_off(o)

    def image(s, name):
        for a, p in s.images:
            if p == name or p.endswith('/' + name):
                return a, p
        raise SystemExit('no image ' + name)

    def segs(s, addr):
        if addr in s._segs:
            return s._segs[addr]
        o = s.off(addr)
        magic, _, _, _, ncmds, _, _ = struct.unpack_from('<7I', s.m, o)
        assert magic == 0xfeedface
        p = o + 28
        secs, cmds = [], []
        for _ in range(ncmds):
            cmd, sz = struct.unpack_from('<2I', s.m, p)
            cmds.append((cmd, p))
            if cmd == 1:
                ns = struct.unpack_from('<I', s.m, p + 48)[0]
                for k in range(ns):
                    q = p + 56 + k * 68
                    sn = s.m[q:q + 16].split(b'\0')[0].decode()
                    gn = s.m[q + 16:q + 32].split(b'\0')[0].decode()
                    a, size = struct.unpack_from('<2I', s.m, q + 32)
                    secs.append((gn, sn, a, size))
            p += sz
        s._segs[addr] = (secs, cmds)
        return s._segs[addr]

    def all_secs(s, name):
        out = []
        for a, p in s.images:
            for gn, sn, sa, sz in s.segs(a)[0]:
                if sn == name:
                    out.append((sa, sz, p))
        return out

    def symbols(s):
        # local symbols live in a separate blob in iOS 6 caches, exports in the per-image symtab
        if s._syms is not None:
            return s._syms
        import os, pickle
        pk = s.path + '.syms.pickle'
        if os.path.exists(pk):
            s._syms = pickle.load(open(pk, 'rb'))
            s._symaddr = [x[0] & ~1 for x in s._syms]
            return s._syms
        syms = []
        if s.lso:
            no, nc, so, ss, eo, ec = struct.unpack_from('<6I', s.m, s.lso)
            base = s.lso
            for i in range(nc):
                strx, typ, sect, desc, val = struct.unpack_from('<IBBhI', s.m, base + no + i * 12)
                if typ & 0x0e == 0x0e and val:
                    syms.append((val, s.cstr_off(base + so + strx)))
        for a, p in s.images:
            _, cmds = s.segs(a)
            for cmd, q in cmds:
                if cmd == 2:
                    symoff, nsyms, stroff, strsize = struct.unpack_from('<4I', s.m, q + 8)
                if cmd == 0xb:
                    il, nl, ie, ne = struct.unpack_from('<4I', s.m, q + 8)
                    for i in list(range(il, il + nl)) + list(range(ie, ie + ne)):
                        strx, typ, sect, desc, val = struct.unpack_from('<IBBhI', s.m, symoff + i * 12)
                        if typ & 0x0e == 0x0e and val:
                            syms.append((val, s.cstr_off(stroff + strx)))
        syms = [x for x in syms if x[1] != '<redacted>']
        syms += s.objc_methods()
        syms.sort()
        s._syms = syms
        s._symaddr = [x[0] & ~1 for x in syms]
        pickle.dump(syms, open(pk, 'wb'))
        return syms

    def sym_at(s, a):
        import bisect
        s.symbols()
        i = bisect.bisect_right(s._symaddr, a & ~1) - 1
        if i < 0:
            return None, 0
        return s._syms[i][1], (a & ~1) - s._symaddr[i]

    def classify(s, a):
        # what does this address point to? cfstring / cstring / selref / classref
        if s._strsec is None:
            s._strsec = {k: s.all_secs(k) for k in ('__cfstring', '__cstring', '__objc_selrefs',
                                                    '__objc_methname', '__objc_classrefs', '__objc_data')}
        for k, lst in s._strsec.items():
            for sa, sz, p in lst:
                if sa <= a < sa + sz:
                    if k == '__cfstring':
                        sp, ln = s.u32(a + 8), s.u32(a + 12)
                        o = s.off(sp)
                        if o is None or ln is None or ln > 4000:
                            return None
                        return '@"%s"' % s.m[o:o + ln].decode('utf-8', 'replace')
                    if k in ('__cstring', '__objc_methname'):
                        return '"%s"' % s.cstr(a)
                    if k == '__objc_selrefs':
                        return 'sel:' + (s.cstr(s.u32(a)) or '?')
                    if k == '__objc_classrefs':
                        return 'class:' + s.class_name(s.u32(a))
                    if k == '__objc_data':
                        return 'class:' + s.class_name(a)
        return None

    def _mlist(s, ml, prefix, cname, out):
        if not ml:
            return
        es, n = s.u32(ml) & 0xfffc, s.u32(ml + 4)
        if not es or n is None or n > 5000:
            return
        for i in range(n):
            q = ml + 8 + i * es
            name = s.cstr(s.u32(q))
            imp = s.u32(q + 8)
            if name and imp:
                out.append((imp, '%s[%s %s]' % (prefix, cname, name)))

    def objc_methods(s):
        # class/category method lists -> "-[Class sel]" at imp
        out = []
        for a, p in s.images:
            for gn, sn, sa, sz in s.segs(a)[0]:
                if sn == '__objc_classlist':
                    for q in range(sa, sa + sz, 4):
                        try:
                            cls = s.u32(q)
                            cn = s.class_name(cls)
                            ro = s.u32(cls + 16) & ~3
                            s._mlist(s.u32(ro + 20), '-', cn, out)
                            meta = s.u32(cls)
                            mro = s.u32(meta + 16) & ~3
                            s._mlist(s.u32(mro + 20), '+', cn, out)
                        except Exception:
                            pass
                if sn == '__objc_catlist':
                    for q in range(sa, sa + sz, 4):
                        try:
                            cat = s.u32(q)
                            catn = s.cstr(s.u32(cat))
                            cn = s.class_name(s.u32(cat + 4)) if s.u32(cat + 4) else '?'
                            nm = '%s(%s)' % (cn, catn)
                            s._mlist(s.u32(cat + 8), '-', nm, out)
                            s._mlist(s.u32(cat + 12), '+', nm, out)
                        except Exception:
                            pass
        return out

    def class_name(s, cls):
        try:
            ro = s.u32(cls + 16) & ~3
            return s.cstr(s.u32(ro + 16)) or '?'
        except Exception:
            return '?'


def disasm(c, start, end):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    md.detail = True
    o = c.off(start)
    code = c.m[o:o + (end - start)]
    regs = {}
    out = []
    for ins in md.disasm(code, start):
        note = ''
        ops = ins.op_str
        if ins.mnemonic.startswith('movw') and ins.operands[1].type == capstone.arm.ARM_OP_IMM:
            regs[ins.operands[0].reg] = ins.operands[1].imm
        elif ins.mnemonic.startswith('movt') and ins.operands[1].type == capstone.arm.ARM_OP_IMM:
            r = ins.operands[0].reg
            regs[r] = (regs.get(r, 0) & 0xffff) | (ins.operands[1].imm << 16)
        elif ins.mnemonic.startswith('add') and len(ins.operands) == 2 and ins.operands[1].type == capstone.arm.ARM_OP_REG \
                and ins.operands[1].reg == capstone.arm.ARM_REG_PC and ins.operands[0].reg in regs:
            r = ins.operands[0].reg
            regs[r] = (regs[r] + ins.address + 4) & 0xffffffff
            v = regs[r]
            t = c.classify(v)
            if t is None:
                w = c.u32(v)
                t2 = c.classify(w) if w else None
                if t2:
                    t = '*' + t2
            note = t or ('0x%x' % v)
        elif ins.mnemonic.startswith('ldr') and 'pc' in ops:
            v = (ins.address + 4) & ~3
            for op in ins.operands:
                if op.type == capstone.arm.ARM_OP_MEM:
                    v += op.mem.disp
            w = c.u32(v)
            if w is not None:
                note = c.classify(w) or ('=0x%x' % w)
        elif ins.mnemonic in ('bl', 'blx', 'b.w', 'b'):
            if ins.operands and ins.operands[0].type == capstone.arm.ARM_OP_IMM:
                n, d = c.sym_at(ins.operands[0].imm)
                if n:
                    note = n + ('+%d' % d if d else '')
        out.append('%08x  %-8s %-30s %s' % (ins.address, ins.mnemonic, ops, ('; ' + note) if note else ''))
    return out


def fn_range(c, name):
    syms = c.symbols()
    for i, (a, n) in enumerate(syms):
        if n == name:
            j = i + 1
            while j < len(syms) and (syms[j][0] & ~1) <= (a & ~1):
                j += 1
            end = syms[j][0] & ~1 if j < len(syms) else (a & ~1) + 0x400
            return a & ~1, min(end, (a & ~1) + 0x3000)
    return None


def main():
    c = Cache(sys.argv[1])
    cmd = sys.argv[2]
    if cmd == 'images':
        for a, p in c.images:
            if len(sys.argv) < 4 or re.search(sys.argv[3], p):
                print('%08x %s' % (a, p))
    elif cmd == 'strings':
        a, p = c.image(sys.argv[3])
        rx = re.compile(sys.argv[4]) if len(sys.argv) > 4 else None
        seen = set()
        for gn, sn, sa, sz in c.segs(a)[0]:
            if sn == '__cfstring':
                for q in range(sa, sa + sz, 16):
                    t = c.classify(q)
                    if t and t not in seen and (not rx or rx.search(t)):
                        seen.add(t); print(t)
            if sn == '__cstring':
                o = c.off(sa)
                for t in c.m[o:o + sz].split(b'\0'):
                    t = '"%s"' % t.decode('utf-8', 'replace')
                    if len(t) > 3 and t not in seen and (not rx or rx.search(t)):
                        seen.add(t); print(t)
    elif cmd == 'syms':
        a, p = c.image(sys.argv[3])
        secs = c.segs(a)[0]
        text = [x for x in secs if x[1] == '__text'][0]
        rx = re.compile(sys.argv[4]) if len(sys.argv) > 4 else None
        for v, n in c.symbols():
            if text[2] <= (v & ~1) < text[2] + text[3] and (not rx or rx.search(n)):
                print('%08x %s' % (v, n))
    elif cmd == 'fn':
        r = fn_range(c, sys.argv[3])
        if not r:
            raise SystemExit('no symbol')
        print('\n'.join(disasm(c, *r)))
    elif cmd == 'xref':
        a, p = c.image(sys.argv[3])
        needle = sys.argv[4]
        secs = c.segs(a)[0]
        text = [x for x in secs if x[1] == '__text'][0]
        syms = [(v & ~1, n) for v, n in c.symbols() if text[2] <= (v & ~1) < text[2] + text[3]]
        for i, (v, n) in enumerate(syms):
            end = syms[i + 1][0] if i + 1 < len(syms) else text[2] + text[3]
            if end - v > 0x4000:
                end = v + 0x4000
            try:
                lines = disasm(c, v, end)
            except Exception:
                continue
            if any(needle in l for l in lines):
                print(n)


if __name__ == '__main__':
    main()
