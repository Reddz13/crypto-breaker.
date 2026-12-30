import concurrent.futures
import math
import random
import time
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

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

def is_probable_prime(n, k=20):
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
  start_time = time.perf_counter()
  if N % 2 == 0:
    return 2, N // 2, 1, time.perf_counter() - start_time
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
          return factor, N // factor, total_steps, time.perf_counter() - start_time

def generate_single_2048(vulnerable=True):
  half_bits = 1024
  p = next_prime(random.getrandbits(half_bits) | (1 << (half_bits - 1)) | 1)
  if vulnerable:
    offset = random.randint(1000, 500000)
    q = next_prime(p + offset)
  else:
    q = next_prime(random.getrandbits(half_bits) | (1 << (half_bits - 1)) | 1)
  return p, q, p * q

def break_2048_fermat(N, max_steps=100000):
  start_time = time.perf_counter()
  a = math.isqrt(N)
  if a * a == N:
    return a, a, 1, time.perf_counter() - start_time
  a += 1
  for step in range(1, max_steps + 1):
    b2 = a * a - N
    b = math.isqrt(b2)
    if b * b == b2:
      return a - b, a + b, step, time.perf_counter() - start_time
    a += 1
  return None, None, max_steps, time.perf_counter() - start_time

def generate_2048_dataset(count=6, inject_flaw=True):
  half_bits = 1024
  keys = []
  shared_p = next_prime(
      random.getrandbits(half_bits) | (1 << (half_bits - 1)) | 1
  )
  flawed_indices = random.sample(range(count), 2) if inject_flaw else []
  for i in range(count):
    p = (
        shared_p
        if i in flawed_indices
        else next_prime(
            random.getrandbits(half_bits) | (1 << (half_bits - 1)) | 1
        )
    )
    q = next_prime(random.getrandbits(half_bits) | (1 << (half_bits - 1)) | 1)
    keys.append(p * q)
  return keys

def batch_gcd_attack(keys_list):
  start_time = time.perf_counter()
  compromised = []
  n = len(keys_list)
  for i in range(n):
    for j in range(i + 1, n):
      g = math.gcd(keys_list[i], keys_list[j])
      if 1 < g < keys_list[i]:
        compromised.append({
            "key1_idx": i + 1,
            "key2_idx": j + 1,
            "shared_p": g,
            "q1": keys_list[i] // g,
            "q2": keys_list[j] // g,
        })
  return compromised, time.perf_counter() - start_time

def parse_real_public_key(file_bytes):
  try:
    pub_key = serialization.load_pem_public_key(file_bytes)
  except Exception:
    pub_key = serialization.load_ssh_public_key(file_bytes)
  numbers = pub_key.public_numbers()
  return numbers.n, numbers.e, pub_key.key_size

def inspect_pem_certificate(pem_text):
  """قراءة بيانات شهادة رقمية بصيغة PEM محلياً لعرض نوع وقوة التشفير"""
  cert = x509.load_pem_x509_certificate(pem_text.encode("utf-8"))
  pub_key = cert.public_key()
  if isinstance(pub_key, rsa.RSAPublicKey):
    numbers = pub_key.public_numbers()
    return {
        "type": "RSA",
        "bits": pub_key.key_size,
        "n": numbers.n,
        "issuer": cert.issuer.rfc4514_string(),
        "expires": str(cert.not_valid_after_utc),
    }
  elif isinstance(pub_key, ec.EllipticCurvePublicKey):
    return {
        "type": f"ECC ({pub_key.curve.name})",
        "bits": pub_key.key_size,
        "n": None,
        "issuer": cert.issuer.rfc4514_string(),
        "expires": str(cert.not_valid_after_utc),
    }
  return {
      "type": "أخرى",
      "bits": 0,
      "n": None,
      "issuer": cert.issuer.rfc4514_string(),
      "expires": str(cert.not_valid_after_utc),
  }

def custom_residue_sieve_breaker(N):
  """
    خوارزمية غربال البقايا الذكي (ابتكار مخصص v1.2):
    تستبعد 75% من الاحتمالات رياضياً عبر تحليل بصمة الرقم N قبل بدء البحث.
    """
  start_time = time.perf_counter()
  steps = 0

  if N % 2 == 0:
    return 2, N // 2, 1, 0, time.perf_counter() - start_time

  # المرحلة 1: تحليل البصمة الرياضية للرقم N (استبعاد الاحتمالات المستحيلة)
  a = math.isqrt(N)
  if a * a == N:
    return a, a, 1, 0, time.perf_counter() - start_time

  # تحديد البقايا الصالحة فقط لـ a^2 - N = b^2 (mod 16)
  valid_mod16 = {0, 1, 4, 9}
  candidates_a = []
  search_window = 50000
  skipped = 0

  for offset in range(1, search_window + 1):
    cand = a + offset
    rem = (cand * cand - N) % 16
    if rem in valid_mod16:
      candidates_a.append(cand)
    else:
      skipped += 1

  # المرحلة 2: البحث الموجه في الاحتمالات الناجية فقط
  for cand in candidates_a:
    steps += 1
    b2 = cand * cand - N
    b = math.isqrt(b2)
    if b * b == b2:
      elapsed = time.perf_counter() - start_time
      return cand - b, cand + b, steps, skipped, elapsed

  # المرحلة 3: الانتقال للمحرك المتوازي إذا كان النطاق أوسع
  p, q, p_steps, _ = ultra_breaker_v4(N, workers=4)
  elapsed = time.perf_counter() - start_time
  return p, q, steps + p_steps, skipped, elapsed

import concurrent.futures
import math
import random
import time
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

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

def is_probable_prime(n, k=20):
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
  start_time = time.perf_counter()
  if N % 2 == 0:
    return 2, N // 2, 1, time.perf_counter() - start_time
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
          return factor, N // factor, total_steps, time.perf_counter() - start_time

def generate_single_2048(vulnerable=True):
  half_bits = 1024
  p = next_prime(random.getrandbits(half_bits) | (1 << (half_bits - 1)) | 1)
  if vulnerable:
    offset = random.randint(1000, 500000)
    q = next_prime(p + offset)
  else:
    q = next_prime(random.getrandbits(half_bits) | (1 << (half_bits - 1)) | 1)
  return p, q, p * q

def break_2048_fermat(N, max_steps=100000):
  start_time = time.perf_counter()
  a = math.isqrt(N)
  if a * a == N:
    return a, a, 1, time.perf_counter() - start_time
  a += 1
  for step in range(1, max_steps + 1):
    b2 = a * a - N
    b = math.isqrt(b2)
    if b * b == b2:
      return a - b, a + b, step, time.perf_counter() - start_time
    a += 1
  return None, None, max_steps, time.perf_counter() - start_time

def generate_2048_dataset(count=6, inject_flaw=True):
  half_bits = 1024
  keys = []
  shared_p = next_prime(
      random.getrandbits(half_bits) | (1 << (half_bits - 1)) | 1
  )
  flawed_indices = random.sample(range(count), 2) if inject_flaw else []
  for i in range(count):
    p = (
        shared_p
        if i in flawed_indices
        else next_prime(
            random.getrandbits(half_bits) | (1 << (half_bits - 1)) | 1
        )
    )
    q = next_prime(random.getrandbits(half_bits) | (1 << (half_bits - 1)) | 1)
    keys.append(p * q)
  return keys

def batch_gcd_attack(keys_list):
  start_time = time.perf_counter()
  compromised = []
  n = len(keys_list)
  for i in range(n):
    for j in range(i + 1, n):
      g = math.gcd(keys_list[i], keys_list[j])
      if 1 < g < keys_list[i]:
        compromised.append({
            "key1_idx": i + 1,
            "key2_idx": j + 1,
            "shared_p": g,
            "q1": keys_list[i] // g,
            "q2": keys_list[j] // g,
        })
  return compromised, time.perf_counter() - start_time

def parse_real_public_key(file_bytes):
  try:
    pub_key = serialization.load_pem_public_key(file_bytes)
  except Exception:
    pub_key = serialization.load_ssh_public_key(file_bytes)
  numbers = pub_key.public_numbers()
  return numbers.n, numbers.e, pub_key.key_size

def inspect_pem_certificate(pem_text):
  cert = x509.load_pem_x509_certificate(pem_text.encode("utf-8"))
  pub_key = cert.public_key()
  if isinstance(pub_key, rsa.RSAPublicKey):
    numbers = pub_key.public_numbers()
    return {
        "type": "RSA",
        "bits": pub_key.key_size,
        "n": numbers.n,
        "issuer": cert.issuer.rfc4514_string(),
        "expires": str(cert.not_valid_after_utc),
    }
  elif isinstance(pub_key, ec.EllipticCurvePublicKey):
    return {
        "type": f"ECC ({pub_key.curve.name})",
        "bits": pub_key.key_size,
        "n": None,
        "issuer": cert.issuer.rfc4514_string(),
        "expires": str(cert.not_valid_after_utc),
    }
  return {
      "type": "أخرى",
      "bits": 0,
      "n": None,
      "issuer": cert.issuer.rfc4514_string(),
      "expires": str(cert.not_valid_after_utc),
  }

def custom_residue_sieve_breaker(N):
  start_time = time.perf_counter()
  steps = 0
  if N % 2 == 0:
    return 2, N // 2, 1, 0, time.perf_counter() - start_time
  a = math.isqrt(N)
  if a * a == N:
    return a, a, 1, 0, time.perf_counter() - start_time
  valid_mod16 = {0, 1, 4, 9}
  candidates_a = []
  skipped = 0
  for offset in range(1, 50001):
    cand = a + offset
    if (cand * cand - N) % 16 in valid_mod16:
      candidates_a.append(cand)
    else:
      skipped += 1
  for cand in candidates_a:
    steps += 1
    b2 = cand * cand - N
    b = math.isqrt(b2)
    if b * b == b2:
      return cand - b, cand + b, steps, skipped, time.perf_counter() - start_time
  p, q, p_steps, _ = ultra_breaker_v4(N, workers=4)
  return p, q, steps + p_steps, skipped, time.perf_counter() - start_time


