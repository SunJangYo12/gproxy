# trace_recvmsg.py
import gdb
import struct

# (gdb) info functions getsockopt
# (gdb) info functions getsockname
# (gdb) info functions recvmsg
# (gdb) source trace_recvmsg.py
# (gdb) python MsgEntryBreakpoint("*0xf7fxxxxx", "recvmsg", "0xf7fdd74c", "0xf7fdd705")
# (gdb) continue
# ---------------------------------------------------------------------
# Cache supaya getsockopt/getsockname tidak dipanggil berulang untuk fd yang sama
# ---------------------------------------------------------------------
_peer_cache = {}
_path_cache = {}


def _call_with_scratch(call_expr, inferior, write_before=None):
    """Helper: geser sp, jalankan inferior call, kembalikan sp -- aman untuk 32-bit (tanpa red zone)."""
    old_sp = int(gdb.parse_and_eval("$sp"))
    new_sp = old_sp - 256
    gdb.execute(f"set $sp = {new_sp}")
    try:
        if write_before:
            write_before(new_sp)
        ret = gdb.parse_and_eval(call_expr)
        return ret, new_sp
    finally:
        gdb.execute(f"set $sp = {old_sp}")


def get_peer_cred(fd, func_addr):
    if fd in _peer_cache:
        return _peer_cache[fd]

    inferior = gdb.selected_inferior()
    result = {"pid": None, "uid": None, "gid": None}

    def setup(sp):
        optlen_addr = sp + 32
        inferior.write_memory(optlen_addr, struct.pack("<I", 12))

    old_sp = int(gdb.parse_and_eval("$sp"))
    new_sp = old_sp - 256
    gdb.execute(f"set $sp = {new_sp}")
    try:
        optval_addr = new_sp + 16
        optlen_addr = new_sp + 32
        inferior.write_memory(optlen_addr, struct.pack("<I", 12))

        call_expr = (
            f"((int (*)(int,int,int,void*,unsigned int*)){func_addr})"
            f"({fd}, 1, 17, (void*){optval_addr}, (unsigned int*){optlen_addr})"
        )
        ret = gdb.parse_and_eval(call_expr)
        if int(ret) == 0:
            raw = inferior.read_memory(optval_addr, 12)
            pid, uid, gid = struct.unpack("<iii", raw)
            result = {"pid": pid, "uid": uid, "gid": gid}
    except gdb.error as e:
        print(f"[get_peer_cred] gagal: {e}")
    finally:
        gdb.execute(f"set $sp = {old_sp}")

    _peer_cache[fd] = result
    return result


def get_sock_path(fd, func_addr):
    if fd in _path_cache:
        return _path_cache[fd]

    inferior = gdb.selected_inferior()
    result = None

    old_sp = int(gdb.parse_and_eval("$sp"))
    new_sp = old_sp - 256
    gdb.execute(f"set $sp = {new_sp}")
    try:
        buf_addr = new_sp + 16
        len_addr = new_sp + 160
        inferior.write_memory(len_addr, struct.pack("<I", 110))

        call_expr = (
            f"((int (*)(int,void*,unsigned int*)){func_addr})"
            f"({fd}, (void*){buf_addr}, (unsigned int*){len_addr})"
        )
        ret = gdb.parse_and_eval(call_expr)
        if int(ret) == 0:
            raw = inferior.read_memory(buf_addr, 110)
            family = struct.unpack_from("<H", raw, 0)[0]
            if family == 1:  # AF_UNIX
                path_bytes = bytes(raw[2:110])
                nul = path_bytes.find(b"\x00")
                if nul == 0:
                    result = "(abstract) " + path_bytes[:32].hex()
                else:
                    end = nul if nul != -1 else len(path_bytes)
                    result = path_bytes[:end].decode(errors="replace")
            else:
                result = f"(family={family}, bukan AF_UNIX)"
    except gdb.error as e:
        print(f"[get_sock_path] gagal: {e}")
    finally:
        gdb.execute(f"set $sp = {old_sp}")

    _path_cache[fd] = result
    return result


def parse_m2_packet(data, buf_addr, fdata):
    """Ganti/isi sesuai kebutuhan parsing payload kamu."""
    print(f"    payload @0x{buf_addr:x} ({len(data)} bytes): {data[:64].hex()}{'...' if len(data) > 64 else ''}")


# ---------------------------------------------------------------------
# FinishBreakpoint: dipasang di entry, trigger otomatis saat recvmsg/sendmsg return
# ---------------------------------------------------------------------
class RecvmsgFinish(gdb.FinishBreakpoint):
    def __init__(self, frame, func_name, sockfd, buf_addr, requested_len, fdata,
                 getsockopt_addr, getsockname_addr):
        super().__init__(frame, internal=False)
        self.func_name = func_name
        self.sockfd = sockfd
        self.buf_addr = buf_addr
        self.requested_len = requested_len
        self.fdata = fdata
        self.getsockopt_addr = getsockopt_addr
        self.getsockname_addr = getsockname_addr

    def stop(self):
        try:
            actual_len = int(gdb.parse_and_eval("$eax"))
            if actual_len <= 0:
                print(f"[{self.func_name} done] fd={self.sockfd} return<=0 ({actual_len})")
                return False

            n = min(actual_len, self.requested_len, 512)
            inf = gdb.selected_inferior()
            data = inf.read_memory(self.buf_addr, n).tobytes()

            peer = get_peer_cred(self.sockfd, self.getsockopt_addr)
            path = get_sock_path(self.sockfd, self.getsockname_addr)

            print(f"[{self.func_name} done] fd={self.sockfd} len={actual_len} "
                  f"peer_pid={peer['pid']} peer_uid={peer['uid']} path={path}")
            parse_m2_packet(data, self.buf_addr, self.fdata)
        except gdb.error as e:
            print(f"[RecvmsgFinish] gagal: {e}")
        return False

    def out_of_scope(self):
        print(f"[{self.func_name}] fd={self.sockfd} keluar scope tanpa return normal")


# ---------------------------------------------------------------------
# Breakpoint entry: pasang di alamat recvmsg/sendmsg (SEBELUM prologue, pastikan via disassemble)
# ---------------------------------------------------------------------
class MsgEntryBreakpoint(gdb.Breakpoint):
    def __init__(self, spec, func_name, getsockopt_addr, getsockname_addr, fdata=None):
        super().__init__(spec, gdb.BP_BREAKPOINT, internal=False)
        self.func_name = func_name
        self.getsockopt_addr = getsockopt_addr
        self.getsockname_addr = getsockname_addr
        self.fdata = fdata

    def stop(self):
        try:
            inf = gdb.selected_inferior()
            frame = gdb.selected_frame()
            is64 = "x86-64" in frame.architecture().name()
            ptr_size = 8 if is64 else 4
            fmt = "<Q" if is64 else "<I"

            if is64:
                sockfd = int(frame.read_register("rdi"))
                msg_addr = int(frame.read_register("rsi"))
            else:
                esp = int(frame.read_register("esp"))
                sockfd = struct.unpack("<I", inf.read_memory(esp + 4, 4).tobytes())[0]
                msg_addr = struct.unpack("<I", inf.read_memory(esp + 8, 4).tobytes())[0]

            hdr_size = 0x38 if is64 else 0x1C
            h = inf.read_memory(msg_addr, hdr_size).tobytes()

            if is64:
                iov = struct.unpack_from(fmt, h, 16)[0]
                iovlen = struct.unpack_from(fmt, h, 24)[0]
                controllen = struct.unpack_from(fmt, h, 40)[0]
                flags = struct.unpack_from("<I", h, 48)[0]
            else:
                iov = struct.unpack_from(fmt, h, 8)[0]
                iovlen = struct.unpack_from(fmt, h, 12)[0]
                controllen = struct.unpack_from(fmt, h, 20)[0]
                flags = struct.unpack_from(fmt, h, 24)[0]

            print(f" -> {self.func_name} fd={sockfd} msg_addr=0x{msg_addr:x} "
                  f"iovlen={iovlen} ctrllen={controllen} flags=0x{flags:x}")

            if iovlen > 0:
                iov0 = inf.read_memory(iov, ptr_size * 2).tobytes()
                buf_addr = struct.unpack_from(fmt, iov0, 0)[0]
                length = struct.unpack_from(fmt, iov0, ptr_size)[0]
                length = min(length, 512)
                print(f" -> iov_buf=0x{buf_addr:x} len={length}")

                # pasang FinishBreakpoint SEKARANG, selagi frame masih fresh,
                # SEBELUM ada inferior call lain (get_peer_cred dipanggil nanti di dalam stop())
                RecvmsgFinish(frame, self.func_name, sockfd, buf_addr, length,
                              self.fdata, self.getsockopt_addr, self.getsockname_addr)
        except gdb.error as e:
            print(f"[MsgEntryBreakpoint] gagal: {e}")
        return False  # tetap jalan otomatis, tidak interaktif
