#!/usr/bin/env python3
"""Minimal Delphi binary-DFM (TPF0) reader.

Value-type byte mapping is version dependent. In *this* image the observed
mapping (validated by parsing the 48197-byte TFORM1 resource to its exact
boundary) is:
 0 vaNull, 1 vaList, 2 vaInt8, 3 vaInt16, 4 vaInt32, 5 vaExtended,
 6 vaString, 7 vaIdent, 8 vaFalse, 9 vaTrue, 10 vaBinary, 11 vaSet,
 12 vaLString, 13 vaSingle, 14 vaCollection, 15 vaCurrency, 16 vaDate,
 17 vaDouble, 18 vaWString, 19 vaInt64, 20 vaUTF8String
Components carry no prefix byte at the top level; children lists are
terminated by a single 0x00 (empty class name).
"""
import json
import struct
import sys


class DFM:
    def __init__(self, b):
        self.b = b
        self.p = 0

    def byte(self):
        v = self.b[self.p]
        self.p += 1
        return v

    def int32(self):
        v = struct.unpack_from("<i", self.b, self.p)[0]
        self.p += 4
        return v

    def sstr(self):
        n = self.byte()
        s = self.b[self.p:self.p + n].decode("latin1")
        self.p += n
        return s

    def value(self):
        t = self.byte()
        if t == 0:
            return None
        if t == 1:  # vaList
            out = []
            while True:
                v = self.value()
                if v is None:
                    break
                out.append(v)
            return out
        if t == 2:
            return self.byte()
        if t == 3:
            v = struct.unpack_from("<h", self.b, self.p)[0]; self.p += 2; return v
        if t == 4:
            return self.int32()
        if t == 5:
            v = self.b[self.p:self.p + 10]; self.p += 10; return v.hex()
        if t == 6:
            return self.sstr()
        if t == 7:
            return {"ident": self.sstr()}
        if t == 8:
            return False
        if t == 9:
            return True
        if t == 10:  # vaBinary
            n = self.int32()
            v = self.b[self.p:self.p + n]; self.p += n
            return {"binary": len(v)}
        if t == 11:  # vaSet
            out = []
            while True:
                s = self.sstr()
                if s == "":
                    break
                out.append(s)
            return out
        if t == 12:  # vaLString
            n = self.int32()
            s = self.b[self.p:self.p + n].decode("latin1"); self.p += n
            return s
        if t == 14:  # vaCollection
            out = []
            while True:
                if self.b[self.p] == 0:
                    self.p += 1
                    break
                self.p += 1  # item flags
                item = {}
                while True:
                    pn = self.sstr()
                    if pn == "":
                        break
                    item[pn] = self.value()
                out.append(item)
            return out
        if t == 13:  # vaSingle
            v = struct.unpack_from("<f", self.b, self.p)[0]; self.p += 4; return v
        if t == 15:  # vaCurrency
            v = self.b[self.p:self.p + 8]; self.p += 8
            return round(struct.unpack("<q", v)[0] / 10000.0, 4)
        if t == 16:  # vaDate
            v = struct.unpack_from("<d", self.b, self.p)[0]; self.p += 8; return v
        if t == 17:  # vaDouble
            v = struct.unpack_from("<d", self.b, self.p)[0]; self.p += 8; return v
        if t == 18:  # vaWString
            n = self.int32()
            s = self.b[self.p:self.p + 2 * n].decode("utf-16-le"); self.p += 2 * n
            return s
        if t == 19:  # vaInt64
            v = struct.unpack_from("<q", self.b, self.p)[0]; self.p += 8; return v
        if t == 20:  # vaUTF8String
            n = self.int32()
            s = self.b[self.p:self.p + n].decode("utf-8", "replace"); self.p += n
            return s
        raise ValueError("unknown value type %d at %#x" % (t, self.p - 1))

    def object(self):
        cls = self.sstr()
        if cls == "":
            return None
        name = self.sstr()
        props = {}
        while True:
            pn = self.sstr()
            if pn == "":
                break
            props[pn] = self.value()
        children = []
        while True:
            o = self.object()
            if o is None:
                break
            children.append(o)
        return {"class": cls, "name": name, "props": props, "children": children}

    def parse(self):
        sig = self.b[:4]
        assert sig == b"TPF0", sig
        self.p = 4
        root = self.object()
        return root, self.p


def load(path, off, size):
    b = open(path, "rb").read()[off:off + size]
    d = DFM(b)
    root, used = d.parse()
    return root, used, len(b)


if __name__ == "__main__":
    path, off, size = sys.argv[1], int(sys.argv[2], 0), int(sys.argv[3], 0)
    root, used, total = load(path, off, size)
    print("consumed %d of %d bytes" % (used, total))
    print(json.dumps(root, indent=1)[:4000])
