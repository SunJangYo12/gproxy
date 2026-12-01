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

def get_peer_cred(fd, func_addr): # addr getsockopt
    inferior = gdb.selected_inferior()
    old_sp = int(gdb.parse_and_eval("$sp"))
    new_sp = old_sp - 128
    gdb.execute(f"set $sp = {new_sp}")

    optval_addr = new_sp + 16
    optlen_addr = optval_addr + 16
    inferior.write_memory(optlen_addr, struct.pack("<I", 12))

    call_expr = (
        f"((int (*)(int,int,int,void*,unsigned int*)){func_addr})"
        f"({fd}, 1, 17, (void*){optval_addr}, (unsigned int*){optlen_addr})"
    )
    ret = gdb.parse_and_eval(call_expr)

    raw = inferior.read_memory(optval_addr, 12)
    pid, uid, gid = struct.unpack("<iii", raw)
    print(f"ret={ret} pid={pid} uid={uid} gid={gid}")
    gdb.execute(f"set $sp = {old_sp}")
    return pid, uid, gid


def get_sock_path(fd, func_addr):
    inferior = gdb.selected_inferior()
    result = None

    old_sp = int(gdb.parse_and_eval("$sp"))
    new_sp = old_sp - 256
    gdb.execute(f"set $sp = {new_sp}")
    try:
        buf_addr = new_sp + 16
        len_addr = new_sp + 160

        # PENTING: zero-init buffer dulu, supaya sisa byte yang tidak
        # ditulis kernel tidak berisi stack garbage
        inferior.write_memory(buf_addr, b"\x00" * 110)
        inferior.write_memory(len_addr, struct.pack("<I", 110))

        call_expr = (
            f"((int (*)(int,void*,unsigned int*)){func_addr})"
            f"({fd}, (void*){buf_addr}, (unsigned int*){len_addr})"
        )
        ret = gdb.parse_and_eval(call_expr)
        if int(ret) == 0:
            actual_len = struct.unpack("<I", inferior.read_memory(len_addr, 4))[0]
            raw = inferior.read_memory(buf_addr, min(actual_len, 110))
            family = struct.unpack_from("<H", raw, 0)[0]

            if actual_len <= 2:
                # cuma family, tidak ada path sama sekali
                result = "(unnamed, tidak ada path)"
            elif family == 1:  # AF_UNIX
                path_bytes = bytes(raw[2:actual_len])
                if path_bytes[0:1] == b"\x00":
                    result = "(abstract) " + path_bytes.hex()
                else:
                    end = path_bytes.find(b"\x00")
                    end = end if end != -1 else len(path_bytes)
                    result = path_bytes[:end].decode(errors="replace")
            else:
                result = f"(family={family}, bukan AF_UNIX)"
    except gdb.error as e:
        print(f"[get_sock_path] gagal: {e}")
    finally:
        gdb.execute(f"set $sp = {old_sp}")

    return result



# ---------------------------------------------------------------------
# FinishBreakpoint: dipasang di entry, trigger otomatis saat recvmsg/sendmsg return
# ---------------------------------------------------------------------
class RecvmsgFinish(gdb.FinishBreakpoint):
    def __init__(self, frame, func_name, sockfd, buf_addr, requested_len, fdata):
        super().__init__(frame, internal=False)
        self.func_name = func_name
        self.sockfd = sockfd
        self.buf_addr = buf_addr
        self.requested_len = requested_len
        self.fdata = fdata

    def stop(self):
        try:
            actual_len = int(gdb.parse_and_eval("$eax"))

            if actual_len <= 0:
                print(f"[{self.func_name} done] fd={self.sockfd} return<=0 ({actual_len})")
                return False

            n = min(actual_len, self.requested_len, 512)
            inf = gdb.selected_inferior()
            data = inf.read_memory(self.buf_addr, n).tobytes()

            # only 32-bit
            #peer = get_peer_cred(self.sockfd, "0xf7fdd74c")
            path = get_sock_path(self.sockfd, "0xf7fdd705")

            print(f"FD: {path}")
            print(f"RETURN [{self.func_name}] fd={self.sockfd} len={actual_len}")
            #print(f"data return ({len(data)} bytes): {data[:64].hex()}{'...' if len(data) > 64 else ''}")

            parse_m2_packet(data, self.buf_addr, self.fdata)

        except gdb.error as e:
            print(f"[RecvmsgFinish] gagal: {e}")
        return False

    def out_of_scope(self):
        print(f"[{self.func_name}] fd={self.sockfd} keluar scope tanpa return normal")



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

        print(f"\n\n -> {func} fd={sockfd} msg_addr=0x{msg_addr:x} iovlen={iovlen} ctrllen={controllen} flags=0x{flags:x}")

        # 1. Ekstrak buffer data dari iovec
        out_m2 = None
        if iovlen > 0:
            iov0 = inf.read_memory(iov, ptr_size*2).tobytes()
            buf_addr, length = struct.unpack(fmt, iov0[0:ptr_size])[0], struct.unpack(fmt, iov0[ptr_size:ptr_size*2])[0]
            print(f" -> iov_buf=0x{buf_addr:x} len={length}")

            length = min(length, 512)
            data = inf.read_memory(buf_addr, length).tobytes()
            #parse_m2_packet(data, buf_addr, fdata)
            #print(f"data init ({len(data)} bytes): {data[:64].hex()}{'...' if len(data) > 64 else ''}")

            # pasang FinishBreakpoint SEKARANG, selagi frame masih fresh,
            # SEBELUM ada inferior call lain (get_peer_cred dipanggil nanti di dalam stop())
            RecvmsgFinish(frame, func, sockfd, buf_addr, length, fdata)
