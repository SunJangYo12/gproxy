import gdb
import json
import os
import sys

RESULT_FILE = "/dev/shm/gdb-replay-result.json"

# GLOBAL
RCLOSE_ADDR = 0xf7ff3a28
RCOV_PATH = ""
expected_edges = set()

# PRIVATE
current_edges = set()
previous_bb = None

class ReplayBreakpoint(gdb.Breakpoint):
    def __init__(self, address):
        self.address = address
        super().__init__("*0x%x" % address, internal=True)

    def stop(self):
        global previous_bb

        if self.address == RCLOSE_ADDR:
            matched = current_edges & expected_edges
            missing = expected_edges - current_edges   # edge yang diharapkan tapi tidak muncul
            extra = current_edges - expected_edges       # edge baru yang tidak ada di snapshot asal

            result = {
                "cov_path": RCOV_PATH,
                "expected_count": len(expected_edges),
                "observed_count": len(current_edges),
                "matched_count": len(matched),
                "missing": [["0x%x" % s, "0x%x" % d] for s, d in sorted(missing)],
                "extra": [["0x%x" % s, "0x%x" % d] for s, d in sorted(extra)],
                "reproduced": missing == set(),  # semua edge yang diharapkan muncul lagi
            }

            with open(RESULT_FILE, "w") as f:
                json.dump(result, f, indent=2)

            print("[replay] reproduced =", result["reproduced"],
                  "missing =", len(missing), "extra =", len(extra))

            current_edges.clear()
            previous_bb = None
            return False

        current_bb = self.address
        if previous_bb is not None:
            current_edges.add((previous_bb, current_bb))
        previous_bb = current_bb
        return False
