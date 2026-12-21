from datetime import datetime
import html
import sqlite3
from pathlib import Path
from zoneinfo import ZoneInfo

import numpy as np
import altair as alt
import pandas as pd
import streamlit as st
import skfuzzy as fuzz
from skfuzzy import control as ctrl

import uuid
from supabase import create_client
from streamlit_cookies_controller import CookieController


# -------------------- Настройки страницы --------------------

st.set_page_config(
    page_title="RiskAnalyzer — оценка рисков",
    page_icon="🛡️",
    layout="wide"
)

# -------------------- Подключение Supabase --------------------

@st.cache_resource
def get_supabase_client():
    return create_client(
        st.secrets["SUPABASE_URL"],
        st.secrets["SUPABASE_SECRET_KEY"]
    )


supabase = get_supabase_client()


# -------------------- Автоматический ID браузера --------------------

cookie_controller = CookieController()

if "device_id" not in st.session_state:
    saved_device_id = cookie_controller.get("risk_device_id")

    if saved_device_id:
        st.session_state.device_id = saved_device_id
    else:
        new_device_id = str(uuid.uuid4())
        cookie_controller.set("risk_device_id", new_device_id)
        st.session_state.device_id = new_device_id

device_id = st.session_state.device_id

st.markdown("""
<style>
    .stApp {
        background: #202938;
        color: #f5f7fa;
    }

    /* Основной текст приложения */
    .stApp p, .stApp li, .stApp label,
    .stApp h1, .stApp h2, .stApp h3, .stApp h4,
    [data-testid="stMarkdownContainer"] p,
    [data-testid="stMarkdownContainer"] li,
    [data-testid="stMarkdownContainer"] strong {
        color: #f5f7fa !important;
        opacity: 1 !important;
        visibility: visible !important;
    }

    /* Раскрывающиеся справочные блоки */
    [data-testid="stExpander"] {
        background: #29384a !important;
        border: 1px solid #718096 !important;
        border-radius: 10px !important;
    }
    [data-testid="stExpander"] details,
    [data-testid="stExpander"] details[open],
    [data-testid="stExpander"] summary,
    [data-testid="stExpander"] summary:hover,
    [data-testid="stExpander"] [data-testid="stExpanderDetails"] {
        background-color: #29384a !important;
        color: #ffffff !important;
        opacity: 1 !important;
        visibility: visible !important;
    }
    [data-testid="stExpander"] summary *,
    [data-testid="stExpander"] summary p,
    [data-testid="stExpander"] summary span,
    [data-testid="stExpander"] [data-testid="stExpanderDetails"] *,
    [data-testid="stExpander"] [data-testid="stMarkdownContainer"] * {
        color: #ffffff !important;
        opacity: 1 !important;
        visibility: visible !important;
    }
    [data-testid="stExpander"] summary {
        border-radius: 9px !important;
        padding: 10px 12px !important;
        font-weight: 650 !important;
    }
    [data-testid="stExpander"] [data-testid="stExpanderDetails"] {
        padding: 12px 16px !important;
    }

    /* Информационные сообщения */
    [data-testid="stAlert"] {
        background: #183b50 !important;
        border: 2px solid #45b7e8 !important;
        border-radius: 10px !important;
    }
    [data-testid="stAlert"] p,
    [data-testid="stAlert"] span,
    [data-testid="stAlert"] div,
    [data-testid="stAlert"] strong {
        color: #ffffff !important;
        opacity: 1 !important;
        visibility: visible !important;
    }

    [data-testid="stDataFrame"] {
        background: #29384a !important;
    }
    [data-testid="stSlider"] label,
    [data-testid="stSlider"] label p,
    [data-testid="stWidgetLabel"] p {
        color: #f5f7fa !important;
    }
    div.stButton > button {
        border-radius: 9px;
        min-height: 42px;
        font-weight: 600;
        background-color: #168bd2 !important;
        color: #ffffff !important;
        border: 1px solid #5dade2 !important;
    }
    div.stButton > button p,
    div.stButton > button span {
        color: #ffffff !important;
    }

    /* Сообщения-подсказки: отдельный стиль вместо стандартного st.info */
    .risk-notice {
        display: block !important;
        width: 100% !important;
        box-sizing: border-box !important;
        background: #183b50 !important;
        color: #ffffff !important;
        border: 2px solid #45b7e8 !important;
        border-radius: 10px !important;
        padding: 14px 18px !important;
        margin: 10px 0 18px 0 !important;
        font-size: 16px !important;
        line-height: 1.55 !important;
        font-weight: 600 !important;
        opacity: 1 !important;
        visibility: visible !important;
        white-space: normal !important;
    }
    .risk-notice * {
        color: #ffffff !important;
        opacity: 1 !important;
        visibility: visible !important;
    }

    /* Текст раскрытых справочных разделов */
    [data-testid="stExpander"] details,
    [data-testid="stExpander"] details > div,
    [data-testid="stExpander"] [data-testid="stExpanderDetails"] {
        background: #29384a !important;
        color: #ffffff !important;
    }
    [data-testid="stExpander"] summary,
    [data-testid="stExpander"] summary * {
        color: #ffffff !important;
        -webkit-text-fill-color: #ffffff !important;
    }
\n</style>
""", unsafe_allow_html=True)


def show_notice(message):
    """Показывает заметное сообщение с фиксированными цветами."""
    safe_message = html.escape(message)
    st.markdown(
        f'<div class="risk-notice">{safe_message}</div>',
        unsafe_allow_html=True
    )


# -------------------- Постоянное хранение истории --------------------

# База данных создаётся рядом с файлом программы.
DB_PATH = Path(__file__).resolve().with_name("risk_history.db")


def init_database():
    """Создаёт таблицу истории, если её ещё нет."""
    with sqlite3.connect(DB_PATH) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                analysis_time TEXT NOT NULL,
                network INTEGER NOT NULL,
                equipment INTEGER NOT NULL,
                data_protection INTEGER NOT NULL,
                failures INTEGER NOT NULL,
                employees INTEGER NOT NULL,
                risk REAL NOT NULL,
                category TEXT NOT NULL
            )
        """)
        connection.commit()


def load_history():
    """Загружает все сохранённые анализы из базы данных."""
    with sqlite3.connect(DB_PATH) as connection:
        connection.row_factory = sqlite3.Row
        records = connection.execute(
            "SELECT * FROM analyses ORDER BY id"
        ).fetchall()

    history = []
    for record in records:
        history.append({
            "time": record["analysis_time"],
            "values": [
                record["network"],
                record["equipment"],
                record["data_protection"],
                record["failures"],
                record["employees"]
            ],
            "risk": record["risk"],
            "category": record["category"]
        })
    return history


def save_analysis(item):
    """Сохраняет один результат анализа."""
    with sqlite3.connect(DB_PATH) as connection:
        connection.execute("""
            INSERT INTO analyses (
                analysis_time, network, equipment, data_protection,
                failures, employees, risk, category
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            item["time"],
            *item["values"],
            item["risk"],
            item["category"]
        ))
        connection.commit()


def clear_saved_history():
    """Удаляет все сохранённые результаты."""
    with sqlite3.connect(DB_PATH) as connection:
        connection.execute("DELETE FROM analyses")
        connection.commit()


init_database()


# -------------------- Нечёткая модель --------------------

risk_pressure = ctrl.Antecedent(np.arange(0, 101, 1), "risk_pressure")
risk = ctrl.Consequent(np.arange(0, 101, 1), "risk")

risk_pressure["low"] = fuzz.trimf(risk_pressure.universe, [0, 0, 40])
risk_pressure["medium"] = fuzz.trimf(risk_pressure.universe, [25, 50, 75])
risk_pressure["high"] = fuzz.trimf(risk_pressure.universe, [60, 100, 100])

risk["low"] = fuzz.trimf(risk.universe, [0, 0, 40])
risk["medium"] = fuzz.trimf(risk.universe, [25, 50, 75])
risk["high"] = fuzz.trimf(risk.universe, [60, 100, 100])

rules = [
    ctrl.Rule(risk_pressure["low"], risk["low"]),
    ctrl.Rule(risk_pressure["medium"], risk["medium"]),
    ctrl.Rule(risk_pressure["high"], risk["high"])
]
fuzzy_system = ctrl.ControlSystem(rules)


def calculate_risk(values):
    """Рассчитывает риск по той же формуле, что и исходная версия."""
    network, equipment, data_protection, failures, employees = values

    pressure = (
        (10 - network) * 0.25
        + (10 - equipment) * 0.15
        + (10 - data_protection) * 0.25
        + failures * 0.20
        + (10 - employees) * 0.15
    ) * 10

    # Граничные случаи: идеальные показатели — 0% риска,
    # максимально неблагоприятные показатели — 100% риска.
    if pressure == 0:
        return 0.0
    if pressure == 100:
        return 100.0

    simulation = ctrl.ControlSystemSimulation(fuzzy_system)
    simulation.input["risk_pressure"] = pressure
    simulation.compute()
    return float(simulation.output["risk"])


def get_category(value):
    if value < 35:
        return "НИЗКИЙ", "🟢"
    if value < 65:
        return "СРЕДНИЙ", "🟠"
    return "ВЫСОКИЙ", "🔴"


def make_recommendations(values):
    recommendations = []
    if values[0] < 6:
        recommendations.append("Усильте защиту школьной сети.")
    if values[1] < 6:
        recommendations.append("Проверьте оборудование и план его технического обслуживания.")
    if values[2] < 6:
        recommendations.append("Улучшите защиту данных и резервное копирование.")
    if values[3] >= 6:
        recommendations.append("Выясните причины частых технических сбоев.")
    if values[4] < 6:
        recommendations.append("Организуйте обучение сотрудников правилам кибербезопасности.")
    if not recommendations:
        recommendations.append(
            "Поддерживайте текущий уровень защиты и регулярно проверяйте систему."
        )
    return recommendations


# -------------------- Справочник критериев --------------------

def show_guide():
    st.subheader("Как оценивать показатели?")
    st.markdown(
        "Оценки выставляются по шкале от **0 до 10** на основании наблюдений, "
        "опроса ответственных сотрудников и доступных результатов проверок. "
        "Не проводите самостоятельные проверки школьной сети без разрешения."
    )

    with st.expander("1. Защищённость сети", expanded=True):
        st.markdown("""
**Что оценивается:** насколько школьная сеть защищена от постороннего доступа и цифровых угроз.

**Что нужно проверить:**
- Используется ли пароль для подключения к школьной сети Wi-Fi.
- Обновляется ли сетевое оборудование.
- Есть ли средства защиты от вредоносных программ.
- Ограничен ли доступ посторонних к школьной сети.

| Балл | Оценка |
|---|---|
| 0–2 | Защита практически отсутствует |
| 3–4 | Защита слабая |
| 5–6 | Защита среднего уровня |
| 7–8 | Хорошая защита |
| 9–10 | Очень высокий уровень защиты |

**Пример:** если используются пароли, современные средства защиты и оборудование регулярно обновляется, можно поставить 8 баллов.
""")

    with st.expander("2. Надёжность оборудования"):
        st.markdown("""
**Что оценивается:** состояние компьютеров, серверов, принтеров и другого школьного оборудования.

**Что нужно проверить:**
- Часто ли компьютеры выходят из строя.
- Насколько давно приобретено оборудование.
- Проводится ли техническое обслуживание.
- Работают ли серверы стабильно.

**Пример:** если большинство компьютеров исправны, регулярно обслуживаются и редко ломаются, можно поставить 8–9 баллов. Если оборудование старое и часто требует ремонта, оценка будет ниже.

**Ориентир:** 0–2 — очень плохое состояние; 3–4 — плохое; 5–6 — удовлетворительное; 7–8 — хорошее; 9–10 — отличное.
""")

    with st.expander("3. Защита данных"):
        st.markdown("""
**Что оценивается:** безопасность информации, которая хранится на школьных компьютерах и в информационных системах.

**Что нужно проверить:**
- Используются ли сложные пароли.
- Есть ли резервные копии важных файлов.
- Ограничен ли доступ к персональным данным.
- Используются ли антивирусные программы.

**Пример:** если школа регулярно создаёт резервные копии, ограничивает доступ к информации и использует средства защиты, можно поставить 8 баллов.

**Ориентир:** 0–2 — защита почти отсутствует; 3–4 — слабая; 5–6 — средняя; 7–8 — хорошая; 9–10 — очень высокая.
""")

    with st.expander("4. Частота технических сбоев"):
        st.markdown("""
**Что оценивается:** насколько часто возникают технические проблемы. Здесь шкала работает наоборот: чем выше балл, тем хуже.

**Что нужно проверить:**
- Как часто пропадает интернет.
- Как часто перестают работать компьютеры.
- Бывают ли сбои школьных электронных систем.
- Как часто приходится обращаться к системному администратору из-за неисправностей.

| Балл | Частота сбоев |
|---|---|
| 0–2 | Очень редко |
| 3–4 | Редко |
| 5–6 | Периодически |
| 7–8 | Часто |
| 9–10 | Очень часто |

**Пример:** если интернет и компьютеры работают стабильно, можно поставить 2 балла.
""")

    with st.expander("5. Подготовка сотрудников"):
        st.markdown("""
**Что оценивается:** насколько хорошо учителя и другие сотрудники школы знают правила цифровой безопасности.

**Что нужно проверить:**
- Знают ли сотрудники, как распознавать подозрительные письма.
- Используют ли они надёжные пароли.
- Знают ли правила работы с персональными данными.
- Проходят ли обучение по кибербезопасности.

**Пример:** если сотрудники регулярно проходят обучение и знают основные правила безопасности, можно поставить 8–9 баллов.

**Ориентир:** 0–2 — знания практически отсутствуют; 3–4 — недостаточные; 5–6 — базовые; 7–8 — хорошие; 9–10 — высокий уровень подготовки.
""")

    show_notice(
        "Важно: для четырёх критериев высокий балл означает хорошее состояние. "
        "Только для частоты технических сбоев высокий балл означает более частые проблемы."
    )


# -------------------- Интерфейс --------------------

if "history" not in st.session_state:
    st.session_state.history = load_history()
    if st.session_state.history:
        st.session_state.last_result = st.session_state.history[-1].copy()
if "show_guide" not in st.session_state:
    st.session_state.show_guide = False

st.title("🛡️ RISK ANALYZER")
st.caption("Интеллектуальная система предварительной оценки рисков цифровой инфраструктуры школы")

if st.button("📘 Как оценивать показатели?", use_container_width=True):
    st.session_state.show_guide = not st.session_state.show_guide

if st.session_state.show_guide:
    show_guide()
    st.divider()

st.subheader("Входные показатели")
show_notice(
    "Установите оценки от 0 до 10. Для защищённости, оборудования, защиты данных "
    "и подготовки сотрудников 10 — лучший результат. Для частоты сбоев 10 означает, "
    "что сбои происходят очень часто."
)

col1, col2 = st.columns(2)
with col1:
    network = st.slider("1. Защищённость сети", 0, 10, 5)
    equipment = st.slider("2. Надёжность оборудования", 0, 10, 5)
    data_protection = st.slider("3. Защита данных", 0, 10, 5)
with col2:
    failures = st.slider("4. Частота технических сбоев", 0, 10, 5)
    employees = st.slider("5. Подготовка сотрудников", 0, 10, 5)

if st.button("🔍 ПРОВЕСТИ АНАЛИЗ", type="primary", use_container_width=True):
    values = [network, equipment, data_protection, failures, employees]
    result = calculate_risk(values)
    category, icon = get_category(result)

    st.session_state.last_result = {
        "time": datetime.now(ZoneInfo("Europe/Moscow")).strftime("%d.%m.%Y %H:%M:%S"),
        "values": values,
        "risk": result,
        "category": category
    }
    st.session_state.history.append(st.session_state.last_result.copy())
    save_analysis(st.session_state.last_result)

if "last_result" in st.session_state:
    result_data = st.session_state.last_result
    category, icon = get_category(result_data["risk"])
    st.divider()
    st.subheader("Результат анализа")
    a, b = st.columns(2)
    a.metric("Уровень риска", f'{result_data["risk"]:.1f}%')
    b.metric("Категория риска", f"{icon} {category}")
    st.progress(min(max(result_data["risk"] / 100, 0.0), 1.0))
    st.subheader("Рекомендации")
    for recommendation in make_recommendations(result_data["values"]):
        st.write("• " + recommendation)

st.divider()
st.header("История анализов")
if st.session_state.history:
    rows = []
    for item in st.session_state.history:
        rows.append({
            "Дата и время": item["time"],
            "Риск": f'{item["risk"]:.1f}%',
            "Категория": item["category"],
            "Защищённость сети": item["values"][0],
            "Надёжность оборудования": item["values"][1],
            "Защита данных": item["values"][2],
            "Частота сбоев": item["values"][3],
            "Подготовка сотрудников": item["values"][4]
        })
    st.dataframe(rows, use_container_width=True, hide_index=True)

    st.subheader("Диаграмма последних анализов")
    recent = st.session_state.history[-10:]

    # Сохраняем обычную вертикальную форму диаграммы из версии v3,
    # но окрашиваем каждый столбец по категории риска.
    chart_rows = []
    for i, item in enumerate(recent, start=1):
        category, _ = get_category(item["risk"])
        chart_rows.append({
            "Анализ": f"Анализ {i}",
            "Уровень риска": float(item["risk"]),
            "Категория": category
        })

    chart_data = pd.DataFrame(chart_rows)
    risk_chart = (
        alt.Chart(chart_data)
        .mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4)
        .encode(
            x=alt.X("Анализ:N", sort=None, title=None,
                    axis=alt.Axis(labelAngle=0)),
            y=alt.Y("Уровень риска:Q", title="Уровень риска, %",
                    scale=alt.Scale(domain=[0, 100])),
            color=alt.Color(
                "Категория:N",
                scale=alt.Scale(
                    domain=["НИЗКИЙ", "СРЕДНИЙ", "ВЫСОКИЙ"],
                    range=["#22c55e", "#f59e0b", "#ef4444"]
                ),
                legend=alt.Legend(title="Категория риска")
            ),
            tooltip=[
                alt.Tooltip("Анализ:N"),
                alt.Tooltip("Уровень риска:Q", format=".1f"),
                alt.Tooltip("Категория:N")
            ]
        )
        .properties(height=300)
    )
    st.altair_chart(risk_chart, use_container_width=True)

    if st.button("Очистить историю"):
        clear_saved_history()
        st.session_state.history = []
        if "last_result" in st.session_state:
            del st.session_state.last_result
        st.rerun()
else:
    show_notice(
        "История пока пуста. Проведите первый анализ, чтобы здесь появились результаты."
    )

st.caption(
    "Учебная модель для предварительной оценки. Она не заменяет профессиональный аудит "
    "информационной безопасности."
)
