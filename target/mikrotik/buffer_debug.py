import gdb
import struct
import traceback
import json
import time
import os

def parse_m2_packet(data, buf_addr, fdata):
    if len(data) < 6:
        print(" -> Data terlalu pendek < 6 byte")
        return

    attr_M2 = {}
    pkt_len = data[0]
    sec_mode = data[1]
    total_len = struct.unpack("<H", data[2:4])[0] # 2 bytes LE
    magic = data[4:6]

    print(f" -> [TRACE] Hit {fdata['count']} => func-addr: {fdata['addr']}")
    print(f" -> M2 PACKET HEADER => {hex(buf_addr)}")
    print(f" Packet Length    : 0x{pkt_len:02x} ({pkt_len})")
    print(f" Security Mode    : 0x{sec_mode:02x} ({sec_mode})")
    print(f" Total Msg Length : 0x{total_len:04x} ({total_len})")
    print(f" Magic            : {magic} = 0x{magic.hex()}")

    # Dump attribute
    if magic == b"M2":
        print("M2 packet")
    else:
        print("Not M2 packet")

    # Dump hex + ascii
    outdump = []
    for i in range(0, pkt_len+50, 16):
        chunk = data[i:i+16]

        hex_part = ' '.join(
            ''.join(f"{b:02x}" for b in chunk[j:j+2])
            for j in range(0, len(chunk), 2)
        )
        ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)

        #print(f" 0x{i:04x}: {hex_part:<43} |{ascii_part}|")
        outdump.append(f" 0x{i:04x}: {hex_part:<43} |{ascii_part}|\n")

    out = "".join(outdump)
    mydir = "/dev/shm/outbuffer"
    name = time.time_ns()

    os.makedirs(mydir, exist_ok=True)

    with open(f"{mydir}/{name}", "w") as fd:
        fd.write(out)



def buffer_trace_debug(func, fdata):
    if func == "recvmsg" or func == "sendmsg":
        inf = gdb.selected_inferior()
        frame = gdb.selected_frame()
        is64 = "x86-64" in frame.architecture().name()
        ptr_size = 8 if is64 else 4
        fmt = "<Q" if is64 else "<I"

        # Argumen
        if is64: sockfd, msg_addr = int(frame.read_register("rdi")), int(frame.read_register("rsi"))
        else:
            esp = int(frame.read_register("esp"))
            sockfd = struct.unpack("<I", inf.read_memory(esp+4,4).tobytes())[0]
            msg_addr = struct.unpack("<I", inf.read_memory(esp+8,4).tobytes())[0]

        # Baca struct msghdr 0x38 byte
        h = inf.read_memory(msg_addr, 0x38).tobytes()
        if is64:
            name, namelen = struct.unpack(fmt, h[0:8])[0], struct.unpack("<I", h[8:12])[0]
            iov, iovlen = struct.unpack(fmt, h[16:24])[0], struct.unpack(fmt, h[24:32])[0]
            control, controllen = struct.unpack(fmt, h[32:40])[0], struct.unpack(fmt, h[40:48])[0]
            flags = struct.unpack("<I", h[48:52])[0]
        else:
            name, namelen = struct.unpack(fmt, h[0:4])[0], struct.unpack(fmt, h[4:8])[0]
            iov, iovlen = struct.unpack(fmt, h[8:12])[0], struct.unpack(fmt, h[12:16])[0]
            control, controllen = struct.unpack(fmt, h[16:20])[0], struct.unpack(fmt, h[20:24])[0]
            flags = struct.unpack(fmt, h[24:28])[0]

        print(f" -> {func} fd={sockfd} msg_addr=0x{msg_addr:x} iovlen={iovlen} ctrllen={controllen} flags=0x{flags:x}")

        # 1. Ekstrak buffer data dari iovec
        out_m2 = None
        if iovlen > 0:
            iov0 = inf.read_memory(iov, ptr_size*2).tobytes()
            buf_addr, length = struct.unpack(fmt, iov0[0:ptr_size])[0], struct.unpack(fmt, iov0[ptr_size:ptr_size*2])[0]
            print(f" -> iov_buf=0x{buf_addr:x} len={length}")

            length = min(length, 512)
            data = inf.read_memory(buf_addr, length).tobytes()
            parse_m2_packet(data, buf_addr, fdata)
