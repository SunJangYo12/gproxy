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
CLOSE_ADDR = 0xf7ff3a28
SIGNAL_FILE = "/dev/shm/atomic-gdb-coverage.json"

found_this_case = []   # alamat BB_LIST yang baru ketemu di testcase saat ini
fuzzcases = 0
found_cov = 0

COLOR_RED = "\033[91m"
COLOR_GREEN = "\033[92m"
COLOR_YELLOW = "\033[93m"
COLOR_RESET = "\033[0m"

def atomic_write(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)

class BBCoverage(gdb.Breakpoint):
    def __init__(self, address, total_cov):
        self.address = address
        self.total_cov = total_cov
        super().__init__("*0x%x" % address, internal=True)

    def stop(self):
        if self.address == CLOSE_ADDR:
            global fuzzcases
            global found_cov
            cov = len(found_this_case)
            fuzzcases += 1
            found_cov += cov

            if cov > 0:
                print(f"{COLOR_GREEN}[+] Fuzzcases={fuzzcases} coverage={found_cov}/{self.total_cov} NEW={cov}{COLOR_RESET}")
            else:
                print(f"[+] Fuzzcases={fuzzcases} coverage={found_cov}/{self.total_cov}")

            atomic_write(SIGNAL_FILE, {
                "seq": fuzzcases,
                "new_hits": ["0x%x" % a for a in found_this_case],
                "new_edge_count": cov,
                "total_cov": self.total_cov,
            })
            found_this_case.clear()

            return False

        found_this_case.append(self.address)
        gdb.post_event(self._deferred_delete)   # cabut segera, demi kecepatan
        return False

    def _deferred_delete(self):
        if self.is_valid():
            self.delete()
            if self.address in BB_LIST:
                print(f"{COLOR_YELLOW}[+] HIT/REMOVE breakpoint: {hex(self.address)}{COLOR_RESET}")
                BB_LIST.remove(self.address)
