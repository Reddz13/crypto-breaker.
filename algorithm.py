
import math
import random
import time

def is_probable_prime(n, k=20):
  """اختبار Miller-Rabin لفحص الأعداد الأولية العملاقة (2048-بت)"""
  if n < 2:
    return False
  if n in (2, 3):
    return True
  if n % 2 == 0:
    return False

  r, d = 0, n - 1
  while d % 2 == 0:
    r += 1
    d //= 2

  for _ in range(k):
    a = random.randrange(2, n - 1)
    x = pow(a, d, n)
    if x == 1 or x == n - 1:
      continue
    for _ in range(r - 1):
      x = pow(x, 2, n)
      if x == n - 1:
        break
    else:
      return False
  return True

def next_prime(n):
  if n % 2 == 0:
    n += 1
  while not is_probable_prime(n):
    n += 2
  return n

def generate_2048_target(vulnerable=True):
  """توليد مفتاح RSA بحجم 2048-بت (617 خانة)"""
  half_bits = 1024
  p = next_prime(random.getrandbits(half_bits) | (1 << (half_bits - 1)) | 1)

  if vulnerable:
    # ثغرة واقعية: توليد q قريب من p (خطأ شائع في مولدات الأرقام الضعيفة)
    offset = random.randint(1000, 500000)
    q = next_prime(p + offset)
  else:
    # مفتاح سليم وآمن تماماً
    q = next_prime(random.getrandbits(half_bits) | (1 << (half_bits - 1)) | 1)

  return p, q, p * q

def break_2048_hunter(N, max_steps=100000):
  """محرك صيد ثغرات 2048-بت"""
  start_time = time.perf_counter()

  # الهجوم الهندسي من الجذر التربيعي (Fermat Attack للأرقام العملاقة)
  a = math.isqrt(N)
  if a * a == N:
    return a, a, 1, time.perf_counter() - start_time

  a += 1
  for step in range(1, max_steps + 1):
    b2 = a * a - N
    b = math.isqrt(b2)
    if b * b == b2:
      p = a - b
      q = a + b
      elapsed = time.perf_counter() - start_time
      return p, q, step, elapsed
    a += 1

  elapsed = time.perf_counter() - start_time
  return None, None, max_steps, elapsed

