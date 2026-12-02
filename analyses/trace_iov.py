import struct

ARCH_ARGS = {
    "arm": ["$r0", "$r1", "$r2"],
    "mips": ["$a0", "$a1", "$a2"],
    "i386:x86-64": ["$rdi", "$rsi", "$rdx"],
}

def get_args(frame):
    arch_name = frame.architecture().name()

    if arch_name == "i386":
        # x86 32-bit cdecl, baca dari $ebp (asumsi prolog "push ebp; mov ebp, esp" sudah jalan)
        # [ebp+0] = saved ebp, [ebp+4] = return addr, [ebp+8] = arg0, [ebp+12] = arg1, [ebp+16] = arg2
        bp = int(frame.read_register("ebp"))
        inferior = gdb.selected_inferior()
        raw = inferior.read_memory(bp + 8, 12)
        fd, msg_ptr, flags = struct.unpack("<3I", raw)
        return [fd, msg_ptr, flags]

    for key, regs in ARCH_ARGS.items():
        if key in arch_name:
            return [int(frame.read_register(r.strip("$"))) for r in regs]

    raise Exception(f"arch belum dihandle: {arch_name}")


def dump_msghdr(msg_ptr, label):
    inferior = gdb.selected_inferior()
    raw = inferior.read_memory(msg_ptr, 28)
    (msg_name, msg_namelen, msg_iov, msg_iovlen,
     msg_control, msg_controllen, msg_flags) = struct.unpack("<7I", raw)

    print(f"--- {label} msghdr @ 0x{msg_ptr:x} ---")
    print(f"  msg_name     = 0x{msg_name:x} (len={msg_namelen})")
    print(f"  msg_iov      = 0x{msg_iov:x}  msg_iovlen = {msg_iovlen}")
    print(f"  msg_control  = 0x{msg_control:x} (len={msg_controllen})")
    print(f"  msg_flags    = {msg_flags}")

    for i in range(msg_iovlen):
        iov_entry = inferior.read_memory(msg_iov + i * 8, 8)
        iov_base, iov_len = struct.unpack("<2I", iov_entry)
        print(f"  iov[{i}] base=0x{iov_base:x} len={iov_len}")
        if iov_len > 0 and label == "recvmsg(after)":
            data = bytes(inferior.read_memory(iov_base, min(iov_len, 64)))
            print(f"         data: {data}")
    print("")


class MsgFinishBP(gdb.FinishBreakpoint):
    def __init__(self, frame, name, msg_ptr):
        super().__init__(frame, internal=False)
        self.name = name
        self.msg_ptr = msg_ptr

    def stop(self):
        ret = int(self.return_value) if self.return_value is not None else -1
        print(f"[{self.name}] return = {ret}")
        if self.name == "recvmsg" and ret > 0:
            dump_msghdr(self.msg_ptr, "recvmsg(after)")
        return False

    def out_of_scope(self):
        print(f"[{self.name}] keluar scope tanpa return normal")


class EntryBP(gdb.Breakpoint):
    def __init__(self, spec, name):
        super().__init__(spec)
        self.name = name

    def stop(self):
        frame = gdb.newest_frame()
        fd, msg_ptr, flags = get_args(frame)
        print(f"[{self.name}] fd={fd} msg=0x{msg_ptr:x} flags={flags}")
        dump_msghdr(msg_ptr, f"{self.name}(before)")
        try:
            MsgFinishBP(frame, self.name, msg_ptr)
        except ValueError:
            pass
        return False


EntryBP("sendmsg", "sendmsg")
EntryBP("recvmsg", "recvmsg")
