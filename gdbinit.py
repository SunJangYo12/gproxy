import gdb
import xmlrpc.client
import base64
import json
import re
import time, threading
import sys,os
import datetime
import struct
from collections import deque

MYFILE = os.path.abspath(os.path.expanduser(__file__))
if os.path.islink(MYFILE):
    MYFILE = os.readlink(MYFILE)
sys.path.insert(0, os.path.dirname(MYFILE) + "/gdbutils")
sys.path.insert(0, os.path.dirname(MYFILE) + "/target/mikrotik")
sys.path.insert(0, os.path.dirname(MYFILE) + "/target/mikrotik/fuzzer")
sys.path.insert(0, os.path.dirname(MYFILE))

from settings import Settings

import sniff_m2 # optional for RE mikrotik protocol
import buffer_debug # optional for RE function debug buffer
import trace_buffer
import trace_memory
import kernel_cmd
import detect_struct
import fuzzer_ptrace
from address_human import AddressHuman, StackHuman, ArchType
from gdb_coverage import BBCoverage, BB_LIST, CLOSE_ADDR
from gdb_repro import ReplayBreakpoint, expected_edges, RCOV_PATH, RCLOSE_ADDR

proxy = xmlrpc.client.ServerProxy("http://127.0.0.1:1337", allow_none=True)


class RegsCommand(gdb.Command):
    """Menampilkan register dan alamat instruksi."""

    def __init__(self):
        super(RegsCommand, self).__init__("regs", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        rip = gdb.parse_and_eval("$rip")
        rsp = gdb.parse_and_eval("$rsp")
        print(f"RIP = {rip}, RSP = {rsp}")


class CommandVersion(gdb.Command):
    """Menampilkan versi binaryninja."""

    def __init__(self):
        super(CommandVersion, self).__init__("cmdversion", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        versi = proxy.version()
        print(versi)

class CommandJump(gdb.Command):
    """Jump to address"""

    def __init__(self):
        super(CommandJump, self).__init__("cmdjump", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        print("jump to: %s" % arg)
        proxy.jump("%s" % arg)


class CommandFuzzPtrace(gdb.Command):
    """Fuzzer ptrace"""

    def __init__(self):
        super(CommandFuzzPtrace, self).__init__("cmdfuzz", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        fuzzer_ptrace.start_fuzz(arg)



class CommandComment(gdb.Command):
    """ makecomm(int addr, string comment) => None
        Add a comment at the location `address`.
        Example: cmdcomment 0x40000 "Important call here!"
    """
    def __init__(self):
        super(CommandComment, self).__init__("cmdcomment", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        #BUG
        try:
            raw_arg = arg.split(" ")
            addr = raw_arg[0]
            comm = raw_arg[1]

            proxy.makecomm(addr, comm)
            print("Comment in: %s" % arg)
        except:
            print("ERR Usage: cmdcomment 0x1234 zzz")


class CommandColor(gdb.Command):
    """ setcolor(int addr [, int color]) => None
        Set the location pointed by `address` with `color`.
        Example:  cmdcolor 0x40000 0xff0000
    """
    def __init__(self):
        super(CommandColor, self).__init__("cmdcolor", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):

        try:
            raw_arg = arg.split(" ")
            addr = raw_arg[0]
            color = raw_arg[1]

            result = proxy.setcolor(addr, color)
            print(result)
            print("Color in: %s" % arg)
        except:
            print(proxy.setcolor(arg))


class CommandColorBlock(gdb.Command):
    def __init__(self):
        super(CommandColorBlock, self).__init__("cmdcolorblock", gdb.COMMAND_USER)

        # def color: cmdcolorblock
        # custom : cmdcolorblock $pc 0xffaa00aa => blue

    def invoke(self, arg, from_tty):

        try:
            raw_arg = arg.split(" ")
            addr = raw_arg[0]
            color = raw_arg[1]

            result = proxy.setcolorblock(addr, color)
            print(result)
        except:
            #rip = int(gdb.parse_and_eval("$rip"))
            rip = int(gdb.parse_and_eval("$eip"))
            rip = str(hex(rip))

            print(proxy.setcolorblock(rip))




class StepSync:
    """Plugin GDB: kirim 'hello' setiap kali RIP berubah (tiap instruksi step)."""

    def __init__(self):
        self.last_rip = None
        gdb.events.stop.connect(self.on_stop)
        print("\n")
        print("    G-proxy v.0.1")
        print("\n")

    def on_stop(self, event):
        try:
            rip = int(gdb.parse_and_eval("$pc"))
        except gdb.error:
            return

        if self.last_rip is None:
            self.last_rip = rip
            return

        if rip != self.last_rip:
            self.last_rip = rip
            print("current_pc=%#x" % self.last_rip)

            proxy.jump("%#x" % self.last_rip)

mikrotik_dump_iter = 0
mikrotik_dump_index = 0
gdb_functions = {}

class TraceBreakpoint(gdb.Breakpoint):
    def __init__(self, addr, func_name=None, bn=None, hook=None, bb=False, target=None):
        super(TraceBreakpoint, self).__init__("*{}".format(addr),
                                              gdb.BP_BREAKPOINT,
                                              internal=False)
        self.silent = True            # tidak menampilkan pesan GDB default
        self.func_name = func_name
        self.addr = addr
        self.bn = bn
        self.hook = hook
        self.inf = gdb.selected_inferior()
        self.target = target

        if self.target == "mikrotik":
            self.mikrotik_dump = "/tmp/mikrotik-dump"

        if bb:
            proxy.set_global("")

    def get_registers(self):
        out = gdb.execute("info registers", to_string=True)
        regs = []
        # regex ambil nama reg di awal baris
        for line in out.splitlines():
            m = re.match(r"^([a-zA-Z0-9]+)\s+", line)
            if m:
                regs.append(m.group(1))
        return regs

    def collect_registers(self):
        result = []
        for r in self.get_registers():
            val = gdb.parse_and_eval("$" + r)
            result.append(f"{r}={val}\n")

        return "".join(result)

    def collect_structure(self, arg):
        aa =  detect_struct.runn(arg, in_gdb=False)
        return aa

    def read_dynamic_config(self, sw):
        out = ""
        try:
            with open("/dev/shm/gproxy.config", "r") as fd:
                for line in fd:
                    key = line.split(":")

                    if key[0] == sw:
                        out = key[1].split("\n")[0]
                        break
        except:
            pass
        return out

    def _append_gdbfunc(self, s, a):
        now = time.time()

        if s in gdb_functions:
            gdb_functions[s]["count"] += 1
            gdb_functions[s]["time"] = now + 3
            gdb_functions[s]["addr"] = a
        else:
            gdb_functions[s] = {
                "count": 1,
                "time": now + 3,
                "block": [],
                "addr": a
            }

    def stop(self):
        gdb_memregs = ""
        gdb_memstruct = ""
        gdb_stack = ""
        gdb_stop = False

        # Comment ini jika ingin lebih cepat
        #cek_global = proxy.cekgdb_global().split("T_T")

        # update breakpoint with basicblock func
#        try:
#            if cek_global[3] == "pause":
#                gdb_stop = True
#        except:
#            pass

        # Dynamic hook for monitoring data
#        if cek_global[0] == self.func_name or cek_global[0] == self.addr:
#            gdb_memregs = self.collect_registers()

#            try:
#                gdb_memstruct = self.collect_structure(cek_global[1])
#            except:
#                pass

#            try:
#                if cek_global[2] == "pause":
#                    gdb_stop = True
#            except:
#                pass


        if self.read_dynamic_config("read_stacks") != "":
            func_name = self.read_dynamic_config("read_stacks")

            if self.func_name == func_name:
                print(f"show stack => {func_name}")

                arch = ArchType()
                arch.get_ptr()

                rsp = int(gdb.parse_and_eval("$rsp"))
                result = []

                for i in range(10):
                    memalign = arch.ptrsize
                    offset = i * memalign
                    addr = arch.align_address(rsp + offset)

                    out = StackHuman().dereference_from(addr, offset)

                    #print(out)

                    js = json.dumps(out)
                    jb = js.encode('utf-8')
                    b64 = base64.b64encode(jb).decode() #decode is b"x" to "x"
                    result.append(b64+"\n")

                gdb_stack = "".join(result)

        elif self.read_dynamic_config("read_registers") != "":
            func_name = self.read_dynamic_config("read_registers")
            if self.func_name == func_name:
                print(f"show regs => {func_name}")
                arch = ArchType()
                arch.get_ptr()
                addrHuman = AddressHuman()
                result = []
                for reg in addrHuman.collect_registers():
                    val = reg.split("=")
                    addr = int(val[1], 0)

                    addrHuman.lookup_address(addr)
                    label = addrHuman.value["label"]
                    raddr = addrHuman.value["addr"]

                    val_reg = StackHuman().get_value(addrHuman, arch, addr)
                    #print(f"{val[0]} = {arch.format_address(addr)} {label}  {val_reg}")
                    val_reg = val_reg.encode().hex()
                    result.append(f"{val[0]}={arch.format_address(addr)}{label} {val_reg}\n")
                gdb_memregs = "".join(result)

        elif self.func_name:
            if self.target == "mikrotik":
                print(f"[TRACE] Hit {self.func_name}  => {self.addr}")

                global mikrotik_dump_iter
                global mikrotik_dump_index

                if mikrotik_dump_iter > 1 and mikrotik_dump_iter % 30 == 1:
                    mikrotik_dump_index += 1
                    mikrotik_dump_iter = 0
                else:
                    mikrotik_dump_iter += 1

                if not os.path.exists(self.mikrotik_dump):
                    os.mkdir(self.mikrotik_dump)

                mikrotik_data = sniff_m2.buffer_trace(self.func_name)
                with open(f"{self.mikrotik_dump}/mik-{mikrotik_dump_index}.jsonl", "a") as fd:
                    fd.write(json.dumps(mikrotik_data) + "\n")

                #proxy.settofrida_func("", "update_gdb_mikrotik")


            elif self.target == "call-count-buffer":
                self._append_gdbfunc(self.func_name, self.addr)

                out = []
                for f_name, data in gdb_functions.items():
                    data_cc = {
                        "count": data['count'],
                        "addr": data['addr'],
                        "name": f_name
                    }
                    out.append(data_cc)
                    #print(f"[TRACE] Hit {data['count']} {f_name}  => {data['addr']}")

                #print(f"Total: {len(gdb_functions)}")
                buffer_debug.buffer_trace_debug(self.func_name, data)
                print("")

            elif self.target == "call-count":
                self._append_gdbfunc(self.func_name, self.addr)

                out = []
                for f_name, data in gdb_functions.items():
                    data_cc = {
                        "count": data['count'],
                        "addr": data['addr'],
                        "name": f_name
                    }
                    out.append(data_cc)
                    print(f"[TRACE] Hit {data['count']} {f_name}  => {data['addr']}")

                print("")
                print(f"Total: {len(gdb_functions)}")

                with open(f"/dev/shm/gdb-hit-cc.jsonl", "w") as fd:
                    fd.write(json.dumps(out) + "\n")




            elif self.target == "zzzzzzz":
                print(f"[TRACE] Hit {self.func_name}  => {self.addr}")
                trace_buffer.buffer_trace(self.func_name)

            if self.bn:
                print(f"[TRACE] Hit {self.func_name}  => {self.addr}")
                output = f"{self.addr}|||{self.func_name}T_T{gdb_memregs}T_T{gdb_memstruct}T_T{gdb_stack}"
                output = base64.b64encode(output.encode()).decode()
                proxy.settogdb(output)

            # Custom hook
            if self.hook:
                print(f"[TRACE] Hit {self.func_name}  => {self.addr}")
                kernel_cmd.hook(self.func_name, proxy)
        else:
            print(f"[TRACE] Hit {self.addr}")
            if self.bn:
                proxy.settogdb(self.addr)
            if self.hook:
                kernel_cmd.hook(self.addr)


        # False lanjutkan jalannya program
        return gdb_stop


count_stats = {}
running = True

class CountBP(gdb.Breakpoint):
    def __init__(self, addr, name):
        super().__init__(f"*{addr}")
        self.addr = addr
        self.name = name

    def gen_heaps(self, func_name, settings):
        func_name_dec = base64.b64decode(func_name).decode()

        if self.name == func_name_dec:
            print(f"\nShow heaps => {func_name} {func_name_dec}")

            cmd = settings.get("heap_cmd")
            output = gdb.execute(cmd, to_string=True)

            if output == "": return

            folder_name = "/dev/shm/heaps/"+func_name

            waktu = datetime.datetime.now()
            waktu = waktu.strftime("%Y-%m-%d-%H:%M:%S")

            if not os.path.exists(folder_name):
                os.makedirs(folder_name)

            with open(f"{folder_name}/{waktu}.txt", "w") as fd:
                fd.write(output)

            print(output)


    def gen_stacks(self, func_name):
        func_name_dec = base64.b64decode(func_name).decode()

        if self.name == func_name_dec:
            print(f"\nShow stack => {func_name} {func_name_dec}")

            arch = ArchType()
            arch.get_ptr()

            if arch.is_32bit:
                rsp = int(gdb.parse_and_eval("$esp"))
            else:
                rsp = int(gdb.parse_and_eval("$rsp"))

            result = []

            for i in range(10):
                memalign = arch.ptrsize
                offset = i * memalign
                addr = arch.align_address(rsp + offset)

                out = StackHuman().dereference_from(addr, offset)

                print(out)

                js = json.dumps(out)
                jb = js.encode('utf-8')
                b64 = base64.b64encode(jb).decode() #decode is b"x" to "x"
                result.append(b64+"\n")

            folder_name = "/dev/shm/stacks/"+func_name

            waktu = datetime.datetime.now()
            waktu = waktu.strftime("%Y-%m-%d-%H:%M:%S")

            if not os.path.exists(folder_name):
                os.makedirs(folder_name)

            with open(f"{folder_name}/{waktu}.txt", "w") as fd:
                fd.write("".join(result))


    def gen_registers(self, func_name):
        func_name_dec = base64.b64decode(func_name).decode()

        if self.name == func_name_dec:

            arch = ArchType()
            arch.get_ptr()

            addrHuman = AddressHuman()
            result = []
            print(f"\n{func_name} ({func_name_dec})")

            for reg in addrHuman.collect_registers():
                val = reg.split("=")
                addr = int(val[1], 0)

                addrHuman.lookup_address(addr)
                label = addrHuman.value["label"]
                raddr = addrHuman.value["addr"]

                val_reg = StackHuman().get_value(addrHuman, arch, addr)
                val_reg = val_reg.encode().hex()
                print(f"{val[0]} = {arch.format_address(addr)} {label}  {val_reg}")

                result.append(f"{val[0]}={arch.format_address(addr)}{label} {val_reg}\n")

            folder_name = "/dev/shm/"+func_name

            waktu = datetime.datetime.now()
            waktu = waktu.strftime("%Y-%m-%d-%H:%M:%S")

            if not os.path.exists(folder_name):
                os.makedirs(folder_name)

            with open(f"{folder_name}/{waktu}.txt", "w") as fd:
                fd.write("".join(result))

    def stop(self):
        settings = Settings()
        for name_base64 in settings.get("show_reg"):
            self.gen_registers(name_base64)
        for name_base64 in settings.get("show_stack"):
            self.gen_stacks(name_base64)
        for name_base64 in settings.get("show_heap"):
            self.gen_heaps(name_base64, settings)

        key = self.addr
        if key not in count_stats:
            count_stats[key] = {
                "name": self.name,
                "count": 0
            }
        count_stats[key]["count"] += 1
        return False

def reporter():
    while running:
        time.sleep(1)

        with open("/tmp/gdb_dprintf.json", "w") as f:
            json.dump(count_stats, f, indent=2)

        #if count_stats:
        #    print("=== stats ===")
        #    for k, v in count_stats.items():
        #        print(f"{k}: {v}")
        #    print("=============")




class LoadTrace(gdb.Command):
    def __init__(self):
        super(LoadTrace, self).__init__("cmdtracefunc", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        #path = arg.strip()
        bn = False
        hook = False
        bblock = False
        dprintf = False
        target = ""

        cmd = arg.split(" ")
        arg = cmd[0]
        try:
            myparam = cmd[1]
        except:
            myparam = ""

        if arg == "run":
            print("[+] starting traces..")

        elif arg == "run-cc-buffer":
            print("[+] starting traces buffer debug call-count..")
            target = "call-count-buffer"
            bn = False

        elif arg == "run-cc":
            print("[+] starting traces call-count..")
            target = "call-count"
            bn = False

        elif arg == "run-mikrotik":
            target = "mikrotik"
            bn = False
            #proxy.settofrida_func("gdb_func", "refresh")

            bipc_out = []
            for bipc in sniff_m2.x3_system:
                dat = bipc.split(",")
                bipc_out.append({
                    "binary": dat[0],
                    "x3_id": dat[1]
                })
            #proxy.settofrida_openwindow("gdb_mikrotik_sniff", bipc_out)

        elif arg == "run-bn":
            print("[+] starting traces..")
            proxy.settofrida_func("gdb_func", "refresh")
            bn = True

        elif arg == "run-bn-block":
            print("[+] starting traces..")
            bn = True
            bblock = True

        elif arg == "run-bn-hookIPC":
            print("[+] starting traces..")
            bn = True
            hook = True

        elif arg == "zzz":
            s = Settings()
            for i in s.get("show_reg"):
                print(i)

        elif arg == "dprintf":
            print("[+] starting traces (dprintf)..")
            dprintf = True
            t = threading.Thread(target=reporter, daemon=True)
            t.start()
            proxy.settofrida_func("gdb_func_dprintf", "refresh")

        elif arg == "gen-import":
            proc = proxy.setgeneratesymbol("import")
            if proc:
                print("[+] success generate import symbol in /tmp/funcs.txt")
            else:
                print("[+] failed!")
            return

        elif arg == "gen-export":
            proc = proxy.setgeneratesymbol("export")
            if proc:
                print("[+] success generate export symbol in /tmp/funcs.txt")
            else:
                print("[+] failed!")
            return

        elif arg == "gen-block":
            if myparam == "":
                print("[!] type param eg. cmdtracefunc gen-block 0x123")
                return

            proc = proxy.setgeneratesymbol("gen-block", myparam)
            if proc:
                print("[+] success generate export symbol in /tmp/funcs.txt")
            else:
                print("[+] failed!")
            return

        elif arg == "coverage-repro":
            if myparam == "":
                print("[!] type param eg. cmdtracefunc coverage-repro ~/corpus_bp/0001.json")
                return

            def load_edges(cov_path):
                with open(cov_path) as f:
                    data = json.load(f)
                edges = [(int(s, 16), int(d, 16)) for s, d in data["edges"]]
                return edges

            def bb_addresses_from_edges(edges):
                addrs = set()
                for src, dst in edges:
                    addrs.add(src)
                    addrs.add(dst)
                return addrs

            RCOV_PATH = myparam #"/home/jin/.binaryninja/plugins/gproxy/target/mikrotik/fuzzer/corpus_bp/000001.cov.json"
            expected_edges = set(load_edges(RCOV_PATH))
            bb_addrs = bb_addresses_from_edges(expected_edges)
            bb_addrs.add(RCLOSE_ADDR)

            for addr in bb_addrs:
                ReplayBreakpoint(addr)
            print("[+] Replay: installed %d breakpoints from %s" % (len(bb_addrs), RCOV_PATH))

            return

        elif arg == "coverage":
            target_bb = []
            with open("/tmp/funcs.txt") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue

                    parts = line.split()
                    addr = int(parts[0], 0)
                    name = parts[1] if len(parts) > 1 else None
                    target_bb.append(addr)

                    if name == "close":
                        CLOSE_ADDR = addr
                        print("[+] handle by close: "+hex(addr))

            BB_LIST = target_bb
            for addr in BB_LIST:
                BBCoverage(addr, len(BB_LIST))

            print("[+] Installed %d basic block breakpoints" % len(BB_LIST))
            return

        else:
            print("\nImportant: binaryninja harus di rebase mengikuti base address gdb")
            print("Usage: cmdtracefunc gen-import <= generate function import addr from binja")
            print("Usage: cmdtracefunc gen-export <= generate function export addr from binja")
            print("Usage: cmdtracefunc gen-block 0x123,0x22.. <= generate function addr from binja by address function block")
            print("Usage: cmdtracefunc coverage <= mengumpulkan coverage by gdb, baca README di target/mikrotik")
            print("Usage: cmdtracefunc dprintf <= trace with dprintf(old) now using breakpoint")
            print("Usage: cmdtracefunc run <= setup breakpoint, continue for start")
            print("Usage: cmdtracefunc run-bn")
            print("          setup breakpoint, continue for start, with send to binaryninja")
            print("Usage: cmdtracefunc run-cc")
            print("          setup breakpoint, continue for start, call count in gdb and dump to file")
            print("Usage: cmdtracefunc run-cc-buffer")
            print("          setup breakpoint, continue for start, call count in gdb and dump to file untuk debug fungsi argumen misal recvmsg")
            print("Usage: cmdtracefunc run-mikrotik <= custom function hook in binary mikrotik for sniff M2 message protocol")

            print("Usage: cmdtracefunc run-bn-block")
            print("          setup breakpoint, continue for start, with send to binaryninja")
            print("          this tracing basic block form func by generate in bn block view")

            print("Usage: cmdtracefunc run-bn-hookIPC")
            print("          setup breakpoint, continue for start, with send to binaryninja")
            print("          Trace function with custom hook by custom /tmp/funcs.txt")
            print("          Hook ini melakukan trace fungsi IPC dan list proses di awal kernel boot")
            print("\n")
            return

        path = "/tmp/funcs.txt"
        if bblock:
            path = "/tmp/blocks.txt"
        try:
            with open(path) as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue

                    parts = line.split()
                    addr = parts[0]
                    name = parts[1] if len(parts) > 1 else None

                    # Pasang trace-breakpoint
                    if bblock:
                        TraceBreakpoint(addr, name, bn, hook, bb=True)
                    elif dprintf:
                        #gdb.execute(f'dprintf *{addr}, "{name}\\n"')
                        CountBP(addr, name)
                    else:
                        TraceBreakpoint(addr, name, bn, hook, target=target)

                    if name:
                        print(f"[+] Tracepoint at {addr} ({name})")
                    else:
                        print(f"[+] Tracepoint at {addr}")

        except Exception as e:
            print(f"Error: {e}")


class LoadTraceMemory(gdb.Command):
    def __init__(self):
        super(LoadTraceMemory, self).__init__("cmdtracememory", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        if arg == "run":
            trace_memory.detect_arch()
            trace_memory.log("[*] Detected arch: %s" % trace_memory.arch)
            trace_memory.install_all()
        else:
            print("usage: cmdtracememory run")


class KernelProcList(gdb.Command):
    def __init__(self):
        super(KernelProcList, self).__init__("cmdkernelproclist", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        if arg == "run":
            kernel_cmd.getListProcess()
        else:
            print("\nusage: cmdkernelproclist run\n")


#RegsCommand()
#CommandVersion()
#CommandJump()
#CommandFuzzPtrace()
#CommandComment()
#CommandColor()
#CommandColorBlock()
#StepSync()
LoadTrace()
#LoadTraceMemory()
#KernelProcList()
#detect_struct.install_all()
