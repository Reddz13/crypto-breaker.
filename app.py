
import streamlit as st
from algorithm import (
    batch_gcd_attack,
    break_2048_fermat,
    generate_2048_dataset,
    generate_rsa_target,
    generate_single_2048,
    inspect_pem_certificate,
    parse_real_public_key,
    ultra_breaker_v4,
)

st.set_page_config(
    page_title="منصة تحليل وكسر التشفير v1.1", page_icon="🛡️", layout="wide"
)
st.title("🛡️ المنصة المتكاملة لتحليل وكسر التشفير (v1.1)")

tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "⚡ المحرك المتوازي (40-96 بت)",
    "🎯 تقارب 2048-بت",
    "🕸️ الصيد الجماعي (Batch GCD)",
    "📂 فاحص المفاتيح (.pem/.pub)",
    "📜 عارض الشهادات الرقمية",
])

with tab1:
  st.subheader("محرك الكسر المتوازي وتجميع القواسم")
  bits = st.slider("اختر حجم المفتاح (بالبت):", 40, 96, 72, 2)
  if st.button("توليد هدف متوسط (N)"):
    _, _, N = generate_rsa_target(bits)
    st.session_state["target_N"] = N
  if "target_N" in st.session_state:
    N = st.session_state["target_N"]
    st.info(f"الرقم العام ({bits}-بت): **{N}**")
    if st.button("🔥 إطلاق الهجوم المتوازي"):
      with st.spinner("جاري المعالجة المتوازية..."):
        p, q, steps, elapsed = ultra_breaker_v4(N, workers=4)
      st.success(f"تم الكسر! العوامل: **{p}** × **{q}**")
      c1, c2, c3 = st.columns(3)
      c1.metric("الوقت", f"{elapsed:.4f} ثانية")
      c2.metric("الخطوات", f"{steps:,}")
      c3.metric(
          "السرعة", f"{int(steps/elapsed if elapsed>0 else steps):,} خطوة/ث"
      )

with tab2:
  st.subheader("اختبار ثغرة تقارب العوامل الأولية (2048-بت)")
  mode = st.radio(
      "نوع المفتاح:",
      ["مفتاح 2048-بت به ثغرة تقارب", "مفتاح 2048-بت سليم (معيار البنوك)"],
  )
  if st.button("توليد مفتاح 2048-بت"):
    with st.spinner("جاري توليد 617 خانة..."):
      _, _, N = generate_single_2048(vulnerable="ثغرة" in mode)
      st.session_state["single_2048"] = N
  if "single_2048" in st.session_state:
    N = st.session_state["single_2048"]
    st.text_area("الرقم العام (N):", str(N), height=110)
    if st.button("🚀 إطلاق هجوم التقارب"):
      p, q, steps, elapsed = break_2048_fermat(N)
      if p:
        st.success(f"تم الكسر في {elapsed:.4f} ثانية ({steps:,} خطوة)!")
        st.text_area("العامل الأول (p):", str(p), height=80)
      else:
        st.error("صمد المفتاح! لا توجد ثغرة تقارب.")

with tab3:
  st.subheader("مسح قاعدة بيانات 2048-بت واكتشاف العوامل المشتركة")
  num_keys = st.slider("عدد المفاتيح:", 4, 15, 6)
  inject = st.checkbox("حقن ثغرة عامل مشترك بين مفتاحين", value=True)
  if st.button("توليد قاعدة بيانات 2048-بت"):
    with st.spinner("جاري توليد المفاتيح العملاقة..."):
      st.session_state["dataset_2048"] = generate_2048_dataset(
          count=num_keys, inject_flaw=inject
      )
  if "dataset_2048" in st.session_state:
    keys = st.session_state["dataset_2048"]
    if st.button("⚡ تنفيذ هجوم Batch GCD الجماعي"):
      results, elapsed = batch_gcd_attack(keys)
      if results:
        st.success(
            f"تم اختراق مفتاحين من حجم 2048-بت في {elapsed:.6f} ثانية!"
        )
        for res in results:
          st.warning(
              f"تم كسر المفتاح #{res['key1_idx']} والمفتاح #{res['key2_idx']}!"
          )
          st.text_area(
              "العامل المشترك (p):", str(res["shared_p"]), height=90
          )
      else:
        st.info(f"جميع المفاتيح سليمة ({elapsed:.6f} ثانية).")

with tab4:
  st.subheader("رفع وفحص ملف مفتاح عام (.pem أو .pub)")
  uploaded_file = st.file_uploader(
      "اختر ملف المفتاح:", type=["pem", "pub", "txt"]
  )
  if uploaded_file is not None:
    try:
      n_real, e_real, key_bits = parse_real_public_key(uploaded_file.read())
      st.success(f"تمت قراءة المفتاح بنجاح! الحجم الفعلي: **{key_bits}-بت**")
      st.write(f"الأس العام (e): **{e_real}**")
      st.text_area("الرقم العام المستخرج (N):", str(n_real), height=110)
      if st.button("🔍 بدء الفحص الأمني للمفتاح"):
        with st.spinner("جاري فحص المفتاح ضد الثغرات الرياضية..."):
          p, q, steps, elapsed = break_2048_fermat(n_real, max_steps=100000)
        if p:
          st.error(
              f"⚠️ تحذير: المفتاح ضعيف وتم كسره في {elapsed:.4f} ثانية!"
          )
          st.text_area("العامل المكتشف (p):", str(p), height=80)
        else:
          st.success(
              "✅ اجتاز المفتاح الفحص بنجاح (لا توجد ثغرة تقارب)."
          )
    except Exception as err:
      st.error(f"تعذرت قراءة الملف: {err}")

with tab5:
  st.subheader("تحليل بيانات الشهادات الرقمية (PEM Certificate Viewer)")
  st.caption(
      "الصق نص أي شهادة رقمية بصيغة PEM هنا لعرض نوع التشفير وطول المفتاح"
      " وتاريخ الانتهاء."
  )
  pem_input = st.text_area(
      "نص الشهادة (-----BEGIN CERTIFICATE-----):", height=160
  )
  if st.button("🔎 قراءة خصائص الشهادة"):
    if pem_input.strip():
      try:
        info = inspect_pem_certificate(pem_input)
        c1, c2 = st.columns(2)
        c1.metric("نوع الخوارزمية", info["type"])
        c2.metric("طول المفتاح", f"{info['bits']}-بت")
        st.write(f"**الجهة المُصدرة:** `{info['issuer']}`")
        st.write(f"**تاريخ الانتهاء:** `{info['expires']}`")
      except Exception as e:
        st.error(f"تأكد من لصق نص شهادة PEM صحيح: {e}")
    else:
      st.warning("يرجى لصق نص الشهادة أولاً.")

import streamlit as st
from algorithm import (
    batch_gcd_attack,
    break_2048_fermat,
    custom_residue_sieve_breaker,
    generate_2048_dataset,
    generate_rsa_target,
    generate_single_2048,
    inspect_pem_certificate,
    parse_real_public_key,
    ultra_breaker_v4,
)

st.set_page_config(
    page_title="منصة تحليل وكسر التشفير v1.2", page_icon="🧠", layout="wide"
)
st.title("🧠 المنصة المتكاملة لتحليل وكسر التشفير (v1.2)")

tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs([
    "⚡ المحرك المتوازي",
    "🎯 تقارب 2048-بت",
    "🕸️ الصيد الجماعي",
    "📂 فاحص الملفات",
    "📜 عارض الشهادات",
    "🧠 خوارزميتي المبتكرة (v1.2)",
])

# (تبقى أكواد tab1 إلى tab5 كما هي تماماً)

# --- التبويب 6: خوارزميتك المبتكرة ---
with tab6:
  st.subheader("خوارزمية غربال البقايا الذكي (Smart Residue Sieve)")
  st.write(
      "تعتمد هذه الخوارزمية على تحليل البقايا التربيعية للرقم المشفر لاستبعاد"
      " 75% من العمليات الحسابية قبل بدء الكسر."
  )

  c_bits = st.slider(
      "اختر حجم المفتاح للاختبار:", 32, 80, 56, 2, key="custom_bits"
  )
  if st.button("توليد هدف لاختبار الخوارزمية المبتكرة"):
    _, _, N_custom = generate_rsa_target(c_bits)
    st.session_state["custom_N"] = N_custom

  if "custom_N" in st.session_state:
    N_c = st.session_state["custom_N"]
    st.info(f"الرقم المستهدف (N): **{N_c}**")
    if st.button("🚀 تشغيل خوارزميتي المبتكرة"):
      p, q, steps, skipped, elapsed = custom_residue_sieve_breaker(N_c)
      st.success(f"تم الكسر بنجاح! العوامل: **{p}** × **{q}**")
      col1, col2, col3 = st.columns(3)
      col1.metric("الوقت المستغرق", f"{elapsed:.5f} ثانية")
      col2.metric("الخطوات المنفذة", f"{steps:,}")
      col3.metric("احتمالات مستبعدة بذكاء", f"{skipped:,}")

import streamlit as st
from algorithm import (
    batch_gcd_attack,
    break_2048_fermat,
    custom_residue_sieve_breaker,
    generate_2048_dataset,
    generate_rsa_target,
    generate_single_2048,
    inspect_pem_certificate,
    parse_real_public_key,
    ultra_breaker_v4,
)

st.set_page_config(
    page_title="منصة تحليل وكسر التشفير v1.2", page_icon="🧠", layout="wide"
)
st.title("🧠 المنصة المتكاملة لتحليل وكسر التشفير (v1.2)")

tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs([
    "⚡ المحرك المتوازي",
    "🎯 تقارب 2048-بت",
    "🕸️ الصيد الجماعي",
    "📂 فاحص الملفات",
    "📜 عارض الشهادات",
    "🧠 خوارزميتي المبتكرة (v1.2)",
])

with tab1:
  st.subheader("محرك الكسر المتوازي وتجميع القواسم")
  bits = st.slider("اختر حجم المفتاح (بالبت):", 40, 96, 72, 2)
  if st.button("توليد هدف متوسط (N)"):
    _, _, N = generate_rsa_target(bits)
    st.session_state["target_N"] = N
  if "target_N" in st.session_state:
    N = st.session_state["target_N"]
    st.info(f"الرقم العام ({bits}-بت): **{N}**")
    if st.button("🔥 إطلاق الهجوم المتوازي"):
      with st.spinner("جاري المعالجة المتوازية..."):
        p, q, steps, elapsed = ultra_breaker_v4(N, workers=4)
      st.success(f"تم الكسر! العوامل: **{p}** × **{q}**")
      c1, c2, c3 = st.columns(3)
      c1.metric("الوقت", f"{elapsed:.4f} ثانية")
      c2.metric("الخطوات", f"{steps:,}")
      c3.metric(
          "السرعة", f"{int(steps/elapsed if elapsed>0 else steps):,} خطوة/ث"
      )

with tab2:
  st.subheader("اختبار ثغرة تقارب العوامل الأولية (2048-بت)")
  mode = st.radio(
      "نوع المفتاح:",
      ["مفتاح 2048-بت به ثغرة تقارب", "مفتاح 2048-بت سليم (معيار البنوك)"],
  )
  if st.button("توليد مفتاح 2048-بت"):
    with st.spinner("جاري توليد 617 خانة..."):
      _, _, N = generate_single_2048(vulnerable="ثغرة" in mode)
      st.session_state["single_2048"] = N
  if "single_2048" in st.session_state:
    N = st.session_state["single_2048"]
    st.text_area("الرقم العام (N):", str(N), height=110)
    if st.button("🚀 إطلاق هجوم التقارب"):
      p, q, steps, elapsed = break_2048_fermat(N)
      if p:
        st.success(f"تم الكسر في {elapsed:.4f} ثانية ({steps:,} خطوة)!")
        st.text_area("العامل الأول (p):", str(p), height=80)
      else:
        st.error("صمد المفتاح! لا توجد ثغرة تقارب.")

with tab3:
  st.subheader("مسح قاعدة بيانات 2048-بت واكتشاف العوامل المشتركة")
  num_keys = st.slider("عدد المفاتيح:", 4, 15, 6)
  inject = st.checkbox("حقن ثغرة عامل مشترك بين مفتاحين", value=True)
  if st.button("توليد قاعدة بيانات 2048-بت"):
    with st.spinner("جاري توليد المفاتيح العملاقة..."):
      st.session_state["dataset_2048"] = generate_2048_dataset(
          count=num_keys, inject_flaw=inject
      )
  if "dataset_2048" in st.session_state:
    keys = st.session_state["dataset_2048"]
    if st.button("⚡ تنفيذ هجوم Batch GCD الجماعي"):
      results, elapsed = batch_gcd_attack(keys)
      if results:
        st.success(
            f"تم اختراق مفتاحين من حجم 2048-بت في {elapsed:.6f} ثانية!"
        )
        for res in results:
          st.warning(
              f"تم كسر المفتاح #{res['key1_idx']} والمفتاح #{res['key2_idx']}!"
          )
          st.text_area(
              "العامل المشترك (p):", str(res["shared_p"]), height=90
          )
      else:
        st.info(f"جميع المفاتيح سليمة ({elapsed:.6f} ثانية).")

with tab4:
  st.subheader("رفع وفحص ملف مفتاح عام (.pem أو .pub)")
  uploaded_file = st.file_uploader(
      "اختر ملف المفتاح:", type=["pem", "pub", "txt"]
  )
  if uploaded_file is not None:
    try:
      n_real, e_real, key_bits = parse_real_public_key(uploaded_file.read())
      st.success(f"تمت قراءة المفتاح بنجاح! الحجم الفعلي: **{key_bits}-بت**")
      st.write(f"الأس العام (e): **{e_real}**")
      st.text_area("الرقم العام المستخرج (N):", str(n_real), height=110)
      if st.button("🔍 بدء الفحص الأمني للمفتاح"):
        with st.spinner("جاري فحص المفتاح ضد الثغرات الرياضية..."):
          p, q, steps, elapsed = break_2048_fermat(n_real, max_steps=100000)
        if p:
          st.error(
              f"⚠️ تحذير: المفتاح ضعيف وتم كسره في {elapsed:.4f} ثانية!"
          )
          st.text_area("العامل المكتشف (p):", str(p), height=80)
        else:
          st.success(
              "✅ اجتاز المفتاح الفحص الأولي بنجاح (لا توجد ثغرة تقارب)."
          )
    except Exception as err:
      st.error(f"تعذرت قراءة الملف: {err}")

with tab5:
  st.subheader("تحليل بيانات الشهادات الرقمية (PEM Certificate Viewer)")
  pem_input = st.text_area(
      "نص الشهادة (-----BEGIN CERTIFICATE-----):", height=160
  )
  if st.button("🔎 قراءة خصائص الشهادة"):
    if pem_input.strip():
      try:
        info = inspect_pem_certificate(pem_input)
        c1, c2 = st.columns(2)
        c1.metric("نوع الخوارزمية", info["type"])
        c2.metric("طول المفتاح", f"{info['bits']}-بت")
        st.write(f"**الجهة المُصدرة:** `{info['issuer']}`")
        st.write(f"**تاريخ الانتهاء:** `{info['expires']}`")
      except Exception as e:
        st.error(f"تأكد من لصق نص شهادة PEM صحيح: {e}")
    else:
      st.warning("يرجى لصق نص الشهادة أولاً.")

with tab6:
  st.subheader("خوارزمية غربال البقايا الذكي (Smart Residue Sieve)")
  st.write(
      "تعتمد هذه الخوارزمية على تحليل البقايا التربيعية للرقم المشفر لاستبعاد"
      " 75% من العمليات الحسابية قبل بدء الكسر."
  )
  c_bits = st.slider(
      "اختر حجم المفتاح للاختبار:", 32, 80, 56, 2, key="custom_bits"
  )
  if st.button("توليد هدف لاختبار الخوارزمية المبتكرة"):
    _, _, N_custom = generate_rsa_target(c_bits)
    st.session_state["custom_N"] = N_custom
  if "custom_N" in st.session_state:
    N_c = st.session_state["custom_N"]
    st.info(f"الرقم المستهدف (N): **{N_c}**")
    if st.button("🚀 تشغيل خوارزميتي المبتكرة"):
      p, q, steps, skipped, elapsed = custom_residue_sieve_breaker(N_c)
      st.success(f"تم الكسر بنجاح! العوامل: **{p}** × **{q}**")
      col1, col2, col3 = st.columns(3)
      col1.metric("الوقت المستغرق", f"{elapsed:.5f} ثانية")
      col2.metric("الخطوات المنفذة", f"{steps:,}")
      col3.metric("احتمالات مستبعدة بذكاء", f"{skipped:,}")



