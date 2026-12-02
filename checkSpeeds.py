import time
from argon2 import PasswordHasher

for t in range(2, 35):
    ph = PasswordHasher(time_cost=t, memory_cost=131072, parallelism=2)
    start = time.perf_counter()
    ph.hash("benchmark-password")
    elapsed = time.perf_counter() - start
    print(f"time_cost={t} -> {elapsed:.3f}s")
