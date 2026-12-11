import json
import os
import socket
import time
import shutil
import subprocess
import random
import sys

REPRO_FILE = "/dev/shm/gdb-replay-result.json"
SIGNAL_FILE = "/dev/shm/atomic-gdb-coverage.json"
HOST, PORT = "192.168.43.1", 8391
WAIT_TIMEOUT = 5  # detik nunggu signal coverage muncul setelah kirim testcase
BASE_PAYLOAD = b'\x27\x06admin\x00\x01$\xaa\xaf\xd1\x91ei\x0c|\x9b\x1f\xfdv\x02\xed\xc6\xcb\xe8\xf5\xb9\xbb\x15\x9f \xa3\xb3\xe0\x02@\xd8P\x01'
#BASE_PAYLOAD = b'\xAA\xAA'

COLOR_RED = "\033[91m"
COLOR_GREEN = "\033[92m"
COLOR_RESET = "\033[0m"

def save_corpus(seq, testcase: bytes):
    os.makedirs("corpus", exist_ok=True)
    os.makedirs("corpus_bp", exist_ok=True)
    with open(f"corpus/{seq:06d}.bin", "wb") as f:
        f.write(testcase)
    shutil.copy(SIGNAL_FILE, f"corpus_bp/{seq:06d}.cov.json")

def save_corpus_timeout(seq, testcase: bytes):
    os.makedirs("crash_timeout", exist_ok=True)
    with open(f"crash_timeout/{seq:06d}.bin", "wb") as f:
        f.write(testcase)
    shutil.copy(SIGNAL_FILE, f"crash_timeout/{seq:06d}.cov.json")

def send_testcase(data: bytes) -> bytes:
    with socket.create_connection((HOST, PORT), timeout=WAIT_TIMEOUT) as s:
        s.send(data)
        return bytearray(s.recv(4096))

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



def pick_seed() -> bytes:
    """Pilih seed acak dari corpus yang sudah ada, atau base_payload kalau corpus kosong."""
    CORPUS_DIR = "corpus"
    if os.path.isdir(CORPUS_DIR):
        entries = [f for f in os.listdir(CORPUS_DIR) if f.endswith(".bin")]
        if entries:
            chosen = random.choice(entries)
            with open(os.path.join(CORPUS_DIR, chosen), "rb") as f:
                return f.read()
    return BASE_PAYLOAD


def mutate(seed: bytes) -> bytes:
    """Panggil radamsa sebagai subprocess: seed masuk lewat stdin, mutasi keluar lewat stdout."""
    result = subprocess.run(
        ["radamsa"],
        input=seed,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=5,
    )
    return result.stdout


def main():
    last_seq = 0

    while True:
        seed = pick_seed()
        testcase = mutate(seed)
        crash_timeout = False

        try:
            req = send_testcase(testcase)
        except (ConnectionError, socket.timeout) as e:
            print(f"{COLOR_RED}[!] No respon=[{e}] payload={len(testcase)}{COLOR_RESET}")
            crash_timeout = True
            req = 0

        sig = wait_for_new_coverage(last_seq)
        if sig is None:
            print(f"{COLOR_RED}[!] timeout nunggu coverage signal — cek apakah target masih hidup / breakpoint ASLR{COLOR_RESET}")
            continue

        last_seq = sig["seq"]
        new_cov = 0

        if sig["new_edge_count"] > 0:
            new_cov = sig['new_edge_count']
            save_corpus(sig["seq"], testcase)

        if crash_timeout:
            save_corpus_timeout(sig["seq"], testcase)
            crash_timeout = False
        else:
            if new_cov > 0:
                print(f"{COLOR_GREEN}[+] Fuzzcases={last_seq} payload={len(testcase)} respon={len(req)} NEW={new_cov}{COLOR_RESET}")
            else:
                print(f"[+] Fuzzcases={last_seq} payload={len(testcase)} respon={len(req)}")


def wait_result_repro(timeout=5):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with open(REPRO_FILE) as f:
                return json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            time.sleep(0.05)
    return None

def repro(testcase_path):
    os.remove(REPRO_FILE)
    with open(testcase_path, "rb") as f:
        data = f.read()

    print(f"[+] send payload {len(data)} byte")
    resp = send_testcase(data)
    print(f"[+] respon: {len(resp)} byte")
    result = wait_result_repro()

    if result is None:
        print("[!] timeout — breakpoint 'close' tidak pernah kena, cek ASLR/target hidup")
    else:
        print(json.dumps(result, indent=2))

if __name__ == "__main__":
    print("")
    print("Fuzzer network v1.0")
    print("")
    print("Menu: ")
    print("1. fuzzer, mulai fuzzer")
    print("2. reproduce, reproduksi input hasil coverage ")
    cmd = input("Type command: ")

    if cmd == "1":
        main()
    elif cmd == "2":
        testcase_path = input("Type path testcase eg. corpus/0001.bin: ")
        repro(testcase_path)
