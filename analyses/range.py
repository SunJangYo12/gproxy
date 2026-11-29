import sys

addr = sys.argv[1]

start = sys.argv[2]
end = sys.argv[3]

print(f"addr: {addr}   {start} - {end}")

if start <= addr <= end:
    print("ada di dalam range")
else:
    print("di luar range")
