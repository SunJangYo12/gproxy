import gdb
import struct
import traceback
import json
import time
import os
import ipaddress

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


# Linux socket constants
SOL_SOCKET = 1

SO_TYPE = 3
SO_ACCEPTCONN = 30
SO_DOMAIN = 39

AF_UNIX = 1
AF_INET = 2
AF_INET6 = 10

SOCKET_TYPES = {
    1: "SOCK_STREAM",
    2: "SOCK_DGRAM",
    3: "SOCK_RAW",
    4: "SOCK_RDM",
    5: "SOCK_SEQPACKET",
}

DOMAINS = {
    1: "AF_UNIX",
    2: "AF_INET",
    10: "AF_INET6",
}


class SocketInfo:
    def __init__(self):
        self.inf = gdb.selected_inferior()
        # Resolve libc function addresses
        self.func = {
            name: self.get_address(name)
            for name in (
                "getsockopt",
                "getsockname",
                "getpeername",
                "malloc",
                "free",
            )
        }
        self.buf = None
        self.length = None

    def get_address(self, name):
        return int(gdb.parse_and_eval(
            f"(unsigned long)&{name}"
        ))

    def call(self, name, signature, args):
        addr = self.func[name]

        expr = (
            f"((int (*)({signature})){addr})"
            f"({args})"
        )

        return int(gdb.parse_and_eval(expr))

    def allocate(self):
        self.buf = int(gdb.parse_and_eval(
            "(unsigned long)malloc(128)"
        ))

        self.length = int(gdb.parse_and_eval(
            "(unsigned long)malloc(4)"
        ))

        if not self.buf or not self.length:
            raise RuntimeError("malloc failed")

        self.inf.write_memory(self.buf, b"\x00" * 128)

    def free(self):
        for addr in (self.buf, self.length):
            if addr:
                try:
                    gdb.parse_and_eval(
                        f"((void (*)(void*)){self.func['free']})({addr})"
                    )
                except gdb.error:
                    pass

        self.buf = None
        self.length = None

    def get_option(self, fd, option):
        self.inf.write_memory(self.buf, b"\x00" * 4)
        self.inf.write_memory(
            self.length,
            struct.pack("<I", 4)
        )
        ret = self.call(
            "getsockopt",
            "int,int,int,void*,unsigned int*",
            f"{fd}, {SOL_SOCKET}, {option}, "
            f"(void*){self.buf}, "
            f"(unsigned int*){self.length}"
        )
        if ret != 0:
            return None

        return struct.unpack(
            "<i",
            self.inf.read_memory(self.buf, 4)
        )[0]

    def get_address_info(self, fd, function):
        self.inf.write_memory(self.buf, b"\x00" * 128)
        self.inf.write_memory(
            self.length,
            struct.pack("<I", 128)
        )
        ret = self.call(
            function,
            "int,void*,unsigned int*",
            f"{fd}, (void*){self.buf}, "
            f"(unsigned int*){self.length}"
        )

        if ret != 0:
            return None

        size = struct.unpack(
            "<I",
            self.inf.read_memory(self.length, 4)
        )[0]

        if size < 2 or size > 128:
            return None

        return bytes(self.inf.read_memory(self.buf, size))

    def decode_address(self, raw):
        if raw is None:
            return "(none)"
        if len(raw) < 2:
            return "(invalid address)"

        family = struct.unpack_from("<H", raw)[0]
        # Unix domain socket
        if family == AF_UNIX:
            if len(raw) <= 2:
                return "(unnamed)"

            path = raw[2:]
            if path.startswith(b"\x00"):
                return "(abstract) " + path[1:].hex()

            path = path.split(b"\x00", 1)[0]
            if not path:
                return "(unnamed)"

            return path.decode(errors="replace")

        # IPv4
        if family == AF_INET:
            if len(raw) < 8:
                return "(invalid IPv4)"

            port = struct.unpack_from("!H", raw, 2)[0]
            ip = ipaddress.IPv4Address(raw[4:8])

            return f"{ip}:{port}"

        # IPv6
        if family == AF_INET6:
            if len(raw) < 28:
                return "(invalid IPv6)"

            port = struct.unpack_from("!H", raw, 2)[0]
            ip = ipaddress.IPv6Address(raw[8:24])
            scope = struct.unpack_from("<I", raw, 24)[0]
            result = f"[{ip}]"

            if scope:
                result += f"%{scope}"
            return f"{result}:{port}"

        return f"(family={family})"

    def run(self, fd):
        self.allocate()
        try:
            # Socket type
            sock_type = self.get_option(fd, SO_TYPE)

            # Socket domain
            domain = self.get_option(fd, SO_DOMAIN)

            # Local address
            local_raw = self.get_address_info(
                fd, "getsockname"
            )
            # Remote address
            remote_raw = self.get_address_info(
                fd, "getpeername"
            )
            # Fallback domain from sockaddr
            if domain is None and local_raw:
                domain = struct.unpack_from(
                    "<H", local_raw
                )[0]
            # Listening socket
            accepting = self.get_option(
                fd, SO_ACCEPTCONN
            )
            print(f"FD          : {fd}")
            print(
                f"DOMAIN      : "
                f"{DOMAINS.get(domain, str(domain))}"
            )
            print(
                f"TYPE        : "
                f"{SOCKET_TYPES.get(sock_type, str(sock_type))}"
            )
            print(
                f"LOCAL       : "
                f"{self.decode_address(local_raw)}"
            )
            print(
                f"REMOTE      : "
                f"{self.decode_address(remote_raw)}"
            )
            if accepting == 1:
                status = "LISTENING"
            elif remote_raw is not None:
                status = "CONNECTED"
            elif local_raw is not None:
                status = "BOUND / UNCONNECTED"
            else:
                status = "UNKNOWN"

            print(f"STATUS      : {status}")
            print("=" * 45)

        finally:
            self.free()



# ---------------------------------------------------------------------
# FinishBreakpoint: dipasang di entry, trigger otomatis saat recvmsg/sendmsg return
# ---------------------------------------------------------------------
class BpFinish(gdb.FinishBreakpoint):
    def __init__(self, frame, func_name, sockfd, buf_addr, requested_len, fdata=None):
        super().__init__(frame, internal=False)
        self.func_name = func_name
        self.sockfd = sockfd
        self.buf_addr = buf_addr
        self.requested_len = requested_len
        self.fdata = fdata

    def stop(self):
        try:
            arch = gdb.selected_frame().architecture().name()
            reg = "$rax" if "x86-64" in arch else "$eax"
            actual_len = int(gdb.parse_and_eval(reg))

            if actual_len <= 0:
                print(f"[{self.func_name} done] fd={self.sockfd} return<=0 ({actual_len})")
                return False

            n = min(actual_len, self.requested_len, 512)
            inf = gdb.selected_inferior()
            data = inf.read_memory(self.buf_addr, n).tobytes()

            # only 32-bit
            #peer = get_peer_cred(self.sockfd, "0xf7fdd74c")
            #path = get_sock_path(self.sockfd, "0xf7fdd705")

            #print(f"FD: {path}")
            print(f"RETURN [{self.func_name}] fd={self.sockfd} len={actual_len}")
            print(f"data return ({len(data)} bytes): {data[:64].hex()}{'...' if len(data) > 64 else ''}")

            #SocketInfo().run(self.sockfd)
            #parse_m2_packet(data, self.buf_addr, self.fdata)

        except gdb.error as e:
            print(f"[RecvmsgFinish] gagal: {e}")
        return False

    def out_of_scope(self):
        print(f"[{self.func_name}] fd={self.sockfd} keluar scope tanpa return normal")

import gdb

class TcpRemoteFinish(gdb.FinishBreakpoint):

    def __init__(self, frame, addr, size):
        super().__init__(frame, internal=False)

        self.addr = addr
        self.size = size
        self.before = bytes(
            gdb.selected_inferior().read_memory(addr, size)
        )

    def stop(self):
        try:
            inf = gdb.selected_inferior()

            after = bytes(
                inf.read_memory(self.addr, self.size)
            )

            print("\n========== TcpRemote CHANGES ==========")
            print(f"Address : 0x{self.addr:08x}")
            print(f"Size    : 0x{self.size:x}")

            changes = []

            for i, (old, new) in enumerate(
                zip(self.before, after)
            ):
                if old != new:
                    changes.append((i, old, new))

            if not changes:
                print("[+] No changes")
                return False

            for offset, old, new in changes:
                print(
                    f"[+0x{offset:03x}] "
                    f"{old:02x} -> {new:02x}"
                )

            print(f"\nTotal changed bytes: {len(changes)}")
            print("=======================================\n")

        except gdb.error as e:
            print(f"[TcpRemoteFinish] {e}")

        return False


def inspect_tcpremote_struct(addr):
    inf = gdb.selected_inferior()

    def u32(offset):
        return int.from_bytes(
            inf.read_memory(addr + offset, 4).tobytes(),
            "little"
        )
    print("\n===== TcpRemote fields struktur =====")
    print(f"vtable       : 0x{u32(0x000):08x}")
    print(f"buffer       : 0x{addr+4:08x}")
    print(f"buffer_len  : {u32(0x2004)}")
    print(f"dispatcher   : 0x{u32(0x2018):08x}")
    print(f"socket_fd    : {u32(0x201c)}")
    print(f"read_flag    : {u32(0x2035) & 0xff}")
    print(f"read_context : 0x{u32(0x2038):08x}")
    print("============================\n")

    return
    print("\n========== DUMP struktur (sub_804fca4)==========")
    print(f"self = 0x{self_addr:08x}")
    data = inf.read_memory(self_addr, 0x203c).tobytes()
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]

        hex_data = " ".join(
            f"{b:02x}" for b in chunk
        )
        print(
            f"+0x{i:03x}: {hex_data}"
        )
    print("=====================================\n")


def buffer_trace_debug(func, fdata):
    if func == "sub_804fca4":
        inf = gdb.selected_inferior()

        self_addr = int(gdb.parse_and_eval("$eax")) & 0xffffffff
        inspect_tcpremote_struct(self_addr)


    elif func == "read":
        inf = gdb.selected_inferior()
        frame = gdb.selected_frame()
        is64 = "x86-64" in frame.architecture().name()
        ptr_size = 8 if is64 else 4
        fmt = "<Q" if is64 else "<I"

        if is64:
            fd = int(frame.read_register("rdi"))
            buf_addr = int(frame.read_register("rsi"))
            requested_len = int(frame.read_register("rdx"))
        else:
            esp = int(frame.read_register("esp"))
            fd = struct.unpack("<I", inf.read_memory(esp + 4, 4).tobytes())[0]
            buf_addr = struct.unpack("<I", inf.read_memory(esp + 8, 4).tobytes())[0]
            requested_len = struct.unpack("<I", inf.read_memory(esp + 12, 4).tobytes())[0]

        BpFinish(frame, func, fd, buf_addr, requested_len)



    elif func == "recvmsg" or func == "sendmsg":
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
            BpFinish(frame, func, sockfd, buf_addr, length, fdata)
