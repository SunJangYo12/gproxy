import gdb
import json
import os

# hardcoded tidak masalah karena diubah di gdbinit
BB_LIST = [
    0x804fca4, 0x804fd70, 0x804fcc4, 0x804fd8a, 0x804fd74,
    0x804fcda, 0x804fd78, 0x804fcfd, 0x804fcef, 0x804fd11,
    0x804fd0b, 0x804fd5b, 0x804fd17, 0x804fcb1, 0x804fd27,
    0x804fd4d, 0x804fd90,
    0xf7ff3a28,  # close
]

SIGNAL_FILE = "/dev/shm/atomic-gdb-coverage.json"
CLOSE_ADDR = 0xf7ff3a28

current_edges = set()
known_edges = set()
previous_bb = None
seq = 0

def atomic_write(path, data: dict):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)  # atomic di filesystem yang sama (tmpfs aman)

class BBCoverage(gdb.Breakpoint):
    def __init__(self, address):
        self.address = address
        super().__init__("*0x%x" % address, internal=True)
        self.fuzzcases = 0

    def stop(self):
        global previous_bb, seq

        if self.address == CLOSE_ADDR:
            new_edges = current_edges - known_edges
            known_edges.update(new_edges)
            total_cov = len(BB_LIST)
            cov = len(current_edges)

            print(f"fuzzcases: {self.fuzzcases} coverage: {cov}/{total_cov}")

            seq += 1
            self.fuzzcases += 1

            atomic_write(SIGNAL_FILE, {
                "seq": seq,
                "fuzzcases": self.fuzzcases,
                "new_edge_count": len(new_edges),
                "edges": [["0x%x" % s, "0x%x" % d] for s, d in sorted(current_edges)],
            })

            current_edges.clear()
            previous_bb = None
            return False  # lanjut jalan, TANPA network IO di sini

        current_bb = self.address
        if previous_bb is not None:
            current_edges.add((previous_bb, current_bb))
        previous_bb = current_bb

        print(hex(self.address))
        gdb.post_event(self._deferred_delete)

        return False

    def _deferred_delete(self):
        if self.is_valid():   # breakpoint belum terhapus dari jalur lain
            self.delete()

            if self.address in BB_LIST:
                print(f"HIT/REMOVE breakpoint: {hex(self.address)}")
                BB_LIST.remove(self.address)

