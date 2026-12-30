
import streamlit as st
from algorithm import break_2048_hunter, generate_2048_target

st.set_page_config(page_title="صائد ثغرات 2048-بت", page_icon="🛡️")
st.title("🛡️ مختبر كسر تشفير 2048-بت (v0.5)")
st.write(
    "اختبر قدرة خوارزميتك على كسر مفاتيح 2048-بت عملاقة (617 خانة) عند وجود"
    " ثغرات في التوليد."
)

mode = st.radio(
    "اختر نوع مفتاح 2048-بت:",
    [
        "مفتاح 2048-بت به ثغرة تقارب (قابل للكسر)",
        "مفتاح 2048-بت سليم (معيار البنوك)",
    ],
)

if st.button("توليد مفتاح 2048-بت عملاق (N)"):
  with st.spinner("جاري توليد عددين أوليين بحجم 1024-بت لكل منهما..."):
    is_vuln = "ثغرة" in mode
    p, q, N = generate_2048_target(vulnerable=is_vuln)
    st.session_state["target_2048"] = N

if "target_2048" in st.session_state:
  N = st.session_state["target_2048"]
  st.text_area(
      f"الرقم العام (N) - الطول: {len(str(N))} خانة عشرية:",
      str(N),
      height=150,
  )

  if st.button("🚀 إطلاق صائد الثغرات على 2048-بت"):
    with st.spinner("جاري تحليل الرقم العملاق..."):
      p, q, steps, elapsed = break_2048_hunter(N)

    if p:
      st.success(f"تم كسر مفتاح 2048-بت في {elapsed:.4f} ثانية فقط!")
      st.metric("عدد الخطوات الحسابية", f"{steps:,}")
      st.text_area("العامل الأول المكتشف (p):", str(p), height=100)
      st.text_area("العامل الثاني المكتشف (q):", str(q), height=100)
    else:
      st.error(
          f"صمد المفتاح بعد {steps:,} خطوة! هذا المفتاح سليم رياضياً ولا يحتوي"
          " على ثغرة تقارب."
      )

