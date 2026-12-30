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


def generate_rsa_target(bits=48):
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


def _single_rho_worker(N, max_steps=100000):
  """عامل بحث مستقل يبدأ من نقطة عشوائية مختلفة"""
  x = random.randint(2, N - 1)
  y = x
  c = random.randint(1, N - 1)
  d = 1
  steps = 0
  f = lambda val: (pow(val, 2, N) + c) % N

  while d == 1 and steps < max_steps:
    steps += 1
    x = f(x)
    y = f(f(y))
    d = math.gcd(abs(x - y), N)
    if d == N:
      x = random.randint(2, N - 1)
      y = x
      c = random.randint(1, N - 1)
      d = 1
  return d if d > 1 else None, steps


def parallel_smart_breaker(N, workers=4):
  """خوارزميتك v0.3: هجوم متوازي متعدد المسارات"""
  start_time = time.perf_counter()

  if N % 2 == 0:
    return 2, N // 2, 1, time.perf_counter() - start_time

  # المرحلة 1: استطلاع المنتصف (Fermat)
  a = math.isqrt(N)
  if a * a == N:
    return a, a, 1, time.perf_counter() - start_time
  a += 1
  for step in range(1, 501):
    b2 = a * a - N
    b = math.isqrt(b2)
    if b * b == b2:
      return a - b, a + b, step, time.perf_counter() - start_time
    a += 1

  # المرحلة 2: إطلاق عدة عمال بحث في نفس الوقت
  total_steps = 500
  while True:
    with concurrent.futures.ThreadPoolExecutor(
        max_workers=workers
    ) as executor:
      futures = [
          executor.submit(_single_rho_worker, N) for _ in range(workers)
      ]
      for future in concurrent.futures.as_completed(futures):
        factor, worker_steps = future.result()
        total_steps += worker_steps
        if factor:
          elapsed = time.perf_counter() - start_time
          return factor, N // factor, total_steps, elapsed
