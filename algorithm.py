import concurrent.futures
import math
import random
import time


def is_prime(n):
  if n < 2:
    return False
  if n in (2, 3):
    return True
  if n % 2 == 0 or n % 3 == 0:
    return False
  for i in range(5, int(math.isqrt(n)) + 1, 6):
    if n % i == 0 or n % (i + 2) == 0:
      return False
  return True


def generate_rsa_target(bits=64):
  min_val = 2 ** (bits // 2 - 1)
  max_val = 2 ** (bits // 2) - 1
  while True:
    p = random.randint(min_val, max_val)
    if is_prime(p):
      break
  while True:
    q = random.randint(min_val, max_val)
    if is_prime(q) and q != p:
      break
  return p, q, p * q


def _brent_batch_worker(N, batch_size=100, max_batches=5000):
  """عامل بحث فائق السرعة يستخدم خوارزمية برنت وتجميع القواسم"""
  y = random.randint(1, N - 1)
  c = random.randint(1, N - 1)
  m = batch_size
  g, r, q = 1, 1, 1
  steps = 0

  while g == 1 and steps < (max_batches * batch_size):
    x = y
    for _ in range(r):
      y = (pow(y, 2, N) + c) % N

    k = 0
    while k < r and g == 1:
      ys = y
      for _ in range(min(m, r - k)):
        y = (pow(y, 2, N) + c) % N
        q = (q * abs(x - y)) % N
        steps += 1
      g = math.gcd(q, N)
      k += m
    r *= 2

  if g == N:
    while True:
      ys = (pow(ys, 2, N) + c) % N
      steps += 1
      g = math.gcd(abs(x - ys), N)
      if g > 1:
        break

  return (g if 1 < g < N else None), steps


def ultra_breaker_v4(N, workers=4):
  """خوارزميتك v0.4: دمج فيرما مع برنت المجمع المتوازي"""
  start_time = time.perf_counter()

  if N % 2 == 0:
    return 2, N // 2, 1, time.perf_counter() - start_time

  # المرحلة 1: استطلاع المنتصف (Fermat)
  a = math.isqrt(N)
  if a * a == N:
    return a, a, 1, time.perf_counter() - start_time
  a += 1
  for step in range(1, 1001):
    b2 = a * a - N
    b = math.isqrt(b2)
    if b * b == b2:
      return a - b, a + b, step, time.perf_counter() - start_time
    a += 1

  # المرحلة 2: إطلاق عمال برنت المجمعين بالتوازي
  total_steps = 1000
  while True:
    with concurrent.futures.ThreadPoolExecutor(
        max_workers=workers
    ) as executor:
      futures = [
          executor.submit(_brent_batch_worker, N) for _ in range(workers)
      ]
      for future in concurrent.futures.as_completed(futures):
        factor, worker_steps = future.result()
        total_steps += worker_steps
        if factor:
          elapsed = time.perf_counter() - start_time
          return factor, N // factor, total_steps, elapsed

