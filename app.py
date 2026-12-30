import streamlit as st
from algorithm import generate_rsa_target, parallel_smart_breaker

st.set_page_config(page_title="مختبر كسر التشفير v0.3", page_icon="🚀")
st.title("🚀 مختبر كسر التشفير المتوازي (v0.3)")

bits = st.slider(
    "اختر حجم المفتاح (بالبت):", min_value=32, max_value=80, value=56, step=2
)

if st.button("توليد هدف تشفير جديد (N)"):
  p, q, N = generate_rsa_target(bits)
  st.session_state["target_N"] = N

if "target_N" in st.session_state:
  N = st.session_state["target_N"]
  st.info(f"الرقم العام المطلوب كسره (N): **{N}**")

  if st.button("⚡ إطلاق الهجوم المتوازي"):
    with st.spinner("4 مسارات تبحث عن العوامل الآن..."):
      p, q, steps, elapsed = parallel_smart_breaker(N, workers=4)

    st.success(f"تم الكسر! العوامل: **{p}** × **{q}**")
    col1, col2 = st.columns(2)
    col1.metric("الوقت المستغرق", f"{elapsed:.5f} ثانية")
    col2.metric("إجمالي الخطوات", f"{steps:,}")
