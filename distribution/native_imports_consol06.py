"""Inspect declared PE imports. Never load or execute a binary."""
from pathlib import Path, PurePosixPath
import re
import struct


def imports(path):
    data = path.read_bytes()
    if not data.startswith(b"MZ"):
        return None
    def value(fmt, offset):
        return struct.unpack_from("<"+fmt, data, offset)[0]
    off = value("I", 0x3C)
    if data[off:off+4] != b"PE\x00\x00":
        raise ValueError("invalid PE signature")
    n = value("H", off+6)
    size = value("H", off+20)
    if not 1 <= n <= 96:
        raise ValueError("invalid section count")
    opt = off+24
    magic = value("H", opt)
    win64 = magic == 0x20b
    if not win64 and magic != 0x10b:
        raise ValueError("unsupported PE format")
    image = value("Q",opt+24) if win64 else value("I",opt+28)
    d = opt + (112 if win64 else 96)
    count = value("I", d-4)
    if d+8*min(count,16)>opt+size:
        raise ValueError("truncated data directories")
    sections=[]
    for i in range(n):
        entry=opt+size+i*40
        _, va, raw_size, raw = struct.unpack_from("<IIII",data,entry+8)
        if raw_size and raw+raw_size>len(data):
            raise ValueError("section beyond file")
        sections.append((va,raw_size,raw))
    def locate(rva, size=1):
        for va, amt, physical in sections:
            if 0 <= rva-va <= amt-size:
                return physical+rva-va
        raise ValueError("PE import points outside raw section")
    def library(rva):
        start=locate(rva)
        stop=data.find(b"\x00",start,min(len(data),start+260))
        if stop<0:
            raise ValueError("unterminated PE import")
        result=data[start:stop].decode("ascii").casefold()
        if not re.fullmatch(r"[a-z0-9_+.-]{1,255}\.dll",result):
            raise ValueError("invalid PE import library name")
        return result
    found=set()
    for index,stride in ((1,20),(13,32)):
        if index>=count:
            continue
        address,length=struct.unpack_from("<II",data,d+8*index)
        if not address:
            continue
        if not stride<=length<=stride*2048:
            raise ValueError("invalid import directory size")
        for j in range(length//stride):
            at=locate(address+j*stride,stride)
            if not any(data[at:at+stride]):
                break
            if index==1:
                rva=value("I",at+12)
            else:
                flags=value("I",at)
                rva=value("I",at+4)
                if flags not in (0,1):
                    raise ValueError("unknown delay import encoding")
                if not flags:
                    rva-=image
            found.add(library(rva))
        else:
            raise ValueError("PE import directory missing terminator")
    return found


def relations(payload, paths):
    dll={}
    for rel in paths:
        name=PurePosixPath(rel).name.casefold()
        if name.endswith(".dll"):
            dll.setdefault(name,[]).append(rel)
    result,unparsed={},[]
    for rel in sorted(paths):
        if PurePosixPath(rel).suffix.lower() not in (".exe",".dll",".pyd"):
            continue
        try:
            names=imports(payload/rel)
            if names is None:
                raise ValueError("missing MZ")
        except (ValueError,UnicodeError,struct.error):
            unparsed.append(rel)
            continue
        result[rel]={}
        for name in sorted(names):
            targets=dll.get(name,[])
            result[rel][name]=targets[0] if len(targets)==1 else None
    return result,unparsed
