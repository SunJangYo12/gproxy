import json
import os
import socket
import time

SIGNAL_FILE = "/dev/shm/atomic-gdb-coverage.json"
HOST, PORT = "192.168.0.100", 8391
WAIT_TIMEOUT = 5  # detik nunggu signal coverage muncul setelah kirim testcase

def send_testcase(data: bytes) -> bytes:
    with socket.create_connection((HOST, PORT), timeout=WAIT_TIMEOUT) as s:
        s.send(data)
        return s.recv(4096)

def read_signal():
    try:
        with open(SIGNAL_FILE) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return None

def wait_for_new_coverage(last_seq, timeout=WAIT_TIMEOUT):
    deadline = time.time() + timeout
    while time.time() < deadline:
        sig = read_signal()
        if sig and sig["seq"] > last_seq:
            return sig
        time.sleep(0.01)
    return None  # timeout = breakpoint 'close' nggak pernah kena (crash? hang? ASLR salah?)

def main():
    last_seq = 0
    base_payload = b'\x27\x06admin\x00\x01$\xaa\xaf\xd1\x91ei\x0c|\x9b\x1f\xfdv\x02\xed\xc6\xcb\xe8\xf5\xb9\xbb\x15\x9f \xa3\xb3\xe0\x02@\xd8P\x01'

    while True:
        testcase = base_payload #mutate(base_payload)

        try:
            send_testcase(testcase)
            print("send")
        except (ConnectionError, socket.timeout) as e:
            print("[!] request gagal:", e)
            continue

        sig = wait_for_new_coverage(last_seq)
        if sig is None:
            print("[!] timeout nunggu coverage signal — cek apakah target masih hidup / breakpoint ASLR")
            continue

        last_seq = sig["seq"]
        if sig["new_edge_count"] > 0:
            print(f"[+] NEW COVERAGE +{sig['new_edge_count']} (fuzzcase {sig['fuzzcases']})")
            # simpan testcase ke corpus di sini

if __name__ == "__main__":
    main()
