import streamlit as st
from algorithm import generate_rsa_target, ultra_breaker_v4

st.set_page_config(page_title="مختبر كسر التشفير v0.4", page_icon="⚡")
st.title("⚡ محرك كسر التشفير الفائق (v0.4)")
st.caption("مدعوم بتقنية تجميع القواسم (Batch GCD) والمعالجة المتوازية")

bits = st.slider(
    "اختر حجم المفتاح (بالبت):", min_value=40, max_value=96, value=72, step=2
)

if st.button("توليد هدف تشفير عملاق (N)"):
  p, q, N = generate_rsa_target(bits)
  st.session_state["target_N"] = N

if "target_N" in st.session_state:
  N = st.session_state["target_N"]
  st.info(f"الرقم العام المطلوب كسره ({bits}-بت): **{N}**")

  if st.button("🔥 إطلاق الهجوم الفائق (v0.4)"):
    with st.spinner("جاري تنفيذ التجميع الرياضي المتوازي..."):
      p, q, steps, elapsed = ultra_breaker_v4(N, workers=4)

    st.success(f"تم اختراق المفتاح بنجاح! العوامل: **{p}** × **{q}**")
    col1, col2, col3 = st.columns(3)
    col1.metric("الوقت المستغرق", f"{elapsed:.4f} ثانية")
    col2.metric("إجمالي الخطوات", f"{steps:,}")
    speed = int(steps / elapsed) if elapsed > 0 else steps
    col3.metric("السرعة", f"{speed:,} خطوة/ث")

