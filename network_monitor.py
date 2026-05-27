"""
Дашборд моніторингу підозрілої активності в мережі.

Streamlit-додаток, що генерує синтетичний журнал мережевих подій,
застосовує власні алгоритми виявлення аномалій (сканування портів,
брутфорс, витік даних, статистичні аномалії) і візуалізує результати
у вигляді інтерактивного дашборду.

Запуск:
    pip install streamlit pandas numpy matplotlib
    streamlit run network_monitor.py

Альтернативно для консольного звіту:
    python network_monitor.py --console
"""

import sys
import os
import math
import random
import heapq
from collections import defaultdict
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import streamlit as st


# ============================================================
# БЛОК 1. Генерація синтетичних мережевих журналів
# ============================================================

def generate_network_logs(n_events: int = 5000, seed: int = 42) -> pd.DataFrame:
    """Створює синтетичний набір мережевих подій з вкрапленими аномаліями."""
    random.seed(seed)
    np.random.seed(seed)

    internal_ips = [f"192.168.1.{i}" for i in range(1, 51)]
    external_ips = (
        [f"203.0.113.{i}" for i in range(1, 30)]
        + [f"198.51.100.{i}" for i in range(1, 30)]
    )

    common_ports = [22, 80, 443, 53, 25, 110, 143, 3389, 445]
    rare_ports = list(range(1024, 1100))

    actions = ["ALLOW", "DENY"]
    protocols = ["TCP", "UDP", "ICMP"]

    records = []
    base_time = datetime(2026, 4, 1, 8, 0, 0)

    for _ in range(n_events):
        ts = base_time + timedelta(seconds=random.randint(0, 86400 * 7))
        src = random.choice(internal_ips + external_ips)
        dst = random.choice(internal_ips)
        port = random.choice(common_ports + rare_ports[:5])
        proto = random.choices(protocols, weights=[0.7, 0.25, 0.05])[0]
        nbytes = max(0, int(np.random.lognormal(7, 1.5)))
        action = random.choices(actions, weights=[0.85, 0.15])[0]
        records.append({
            "timestamp": ts,
            "src_ip": src,
            "dst_ip": dst,
            "port": port,
            "protocol": proto,
            "bytes": nbytes,
            "action": action,
        })

    # Сценарій 1: сканування портів
    attacker = "203.0.113.66"
    scan_t = base_time + timedelta(days=2, hours=3)
    for p in range(20, 200):
        records.append({
            "timestamp": scan_t + timedelta(seconds=p),
            "src_ip": attacker,
            "dst_ip": "192.168.1.10",
            "port": p,
            "protocol": "TCP",
            "bytes": random.randint(40, 80),
            "action": "DENY",
        })

    # Сценарій 2: брутфорс SSH
    brute_ip = "198.51.100.77"
    brute_t = base_time + timedelta(days=4, hours=2, minutes=15)
    for i in range(120):
        records.append({
            "timestamp": brute_t + timedelta(seconds=i * 2),
            "src_ip": brute_ip,
            "dst_ip": "192.168.1.5",
            "port": 22,
            "protocol": "TCP",
            "bytes": random.randint(80, 200),
            "action": "DENY",
        })

    # Сценарій 3: витік даних
    leak_t = base_time + timedelta(days=5, hours=23)
    for i in range(40):
        records.append({
            "timestamp": leak_t + timedelta(seconds=i * 5),
            "src_ip": "192.168.1.27",
            "dst_ip": random.choice(external_ips),
            "port": 443,
            "protocol": "TCP",
            "bytes": random.randint(50_000_000, 100_000_000),
            "action": "ALLOW",
        })

    df = pd.DataFrame(records).sort_values("timestamp").reset_index(drop=True)
    return df


# ============================================================
# БЛОК 2. Власні реалізації базових алгоритмів
# ============================================================

def quicksort(arr, key=lambda x: x):
    """Власна реалізація QuickSort. Складність O(n log n) у середньому."""
    if len(arr) <= 1:
        return list(arr)
    pivot = arr[len(arr) // 2]
    pkey = key(pivot)
    left = [x for x in arr if key(x) < pkey]
    middle = [x for x in arr if key(x) == pkey]
    right = [x for x in arr if key(x) > pkey]
    return quicksort(left, key) + middle + quicksort(right, key)


def binary_search(arr, target, key=lambda x: x) -> int:
    """Бінарний пошук у відсортованому масиві. Складність O(log n)."""
    lo, hi = 0, len(arr) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        val = key(arr[mid])
        if val == target:
            return mid
        if val < target:
            lo = mid + 1
        else:
            hi = mid - 1
    return -1


def top_k_heavy_hitters(df: pd.DataFrame, k: int = 10, column: str = "src_ip"):
    """Топ-K найактивніших значень через мін-купу. Складність O(n log k)."""
    counts = defaultdict(int)
    for v in df[column]:
        counts[v] += 1
    heap = []
    for ip, cnt in counts.items():
        if len(heap) < k:
            heapq.heappush(heap, (cnt, ip))
        elif cnt > heap[0][0]:
            heapq.heapreplace(heap, (cnt, ip))
    return [(ip, cnt) for cnt, ip in sorted(heap, reverse=True)]


# ============================================================
# БЛОК 3. Виявлення аномалій
# ============================================================

def zscore_anomalies(values, threshold: float = 3.0):
    """Знаходить значення з |Z-score| >= threshold. Складність O(n)."""
    n = len(values)
    if n < 2:
        return []
    mean = sum(values) / n
    var = sum((v - mean) ** 2 for v in values) / n
    std = math.sqrt(var)
    if std == 0:
        return []
    out = []
    for i, v in enumerate(values):
        z = (v - mean) / std
        if abs(z) >= threshold:
            out.append((i, v, z))
    return out


def sliding_window_count(timestamps, window_seconds: int = 60):
    """Кількість подій у плаваючому вікні через два покажчики. O(n)."""
    n = len(timestamps)
    counts = [0] * n
    left = 0
    for right in range(n):
        while timestamps[right] - timestamps[left] > window_seconds:
            left += 1
        counts[right] = right - left + 1
    return counts


def detect_port_scan(df: pd.DataFrame, window_seconds: int = 60,
                     port_threshold: int = 20):
    """Виявляє сканування портів: один src_ip → багато портів за вікно."""
    suspects = []
    for src_ip, group in df.groupby("src_ip"):
        g = group.sort_values("timestamp").reset_index(drop=True)
        ts = g["timestamp"].tolist()
        ports = g["port"].tolist()
        left = 0
        for right in range(len(ts)):
            while (ts[right] - ts[left]).total_seconds() > window_seconds:
                left += 1
            uniq = len(set(ports[left:right + 1]))
            if uniq >= port_threshold:
                suspects.append({
                    "src_ip": src_ip,
                    "time": ts[right],
                    "unique_ports": uniq,
                })
                break
    return suspects


def detect_brute_force(df: pd.DataFrame, window_seconds: int = 300,
                       fail_threshold: int = 30):
    """Виявляє брутфорс: багато DENY від однієї пари IP→IP за вікно."""
    denied = df[df["action"] == "DENY"]
    suspects = []
    for (src, dst), group in denied.groupby(["src_ip", "dst_ip"]):
        g = group.sort_values("timestamp").reset_index(drop=True)
        ts = g["timestamp"].tolist()
        left = 0
        for right in range(len(ts)):
            while (ts[right] - ts[left]).total_seconds() > window_seconds:
                left += 1
            cnt = right - left + 1
            if cnt >= fail_threshold:
                suspects.append({
                    "src_ip": src,
                    "dst_ip": dst,
                    "time": ts[right],
                    "failed_attempts": cnt,
                })
                break
    return suspects


def detect_data_exfiltration(df: pd.DataFrame,
                             byte_threshold: int = 10_000_000) -> pd.DataFrame:
    """Знаходить події з великим об'ємом, спрямовані з внутрішньої мережі назовні."""
    internal = df["src_ip"].str.startswith("192.168.")
    external = ~df["dst_ip"].str.startswith("192.168.")
    return df[internal & external & (df["bytes"] >= byte_threshold)].copy()


def compute_risk_score(row, blacklist=None) -> int:
    """Інтегральний бал ризику події (0..100)."""
    blacklist = blacklist or set()
    score = 0
    if row["action"] == "DENY":
        score += 30
    if row["port"] in {22, 23, 3389, 445}:
        score += 20
    if row["bytes"] > 10_000_000:
        score += 25
    hour = row["timestamp"].hour
    if hour < 6 or hour > 22:
        score += 15
    if row["src_ip"] in blacklist:
        score += 40
    return min(score, 100)


def severity_label(score: int) -> str:
    if score >= 70:
        return "CRITICAL"
    if score >= 40:
        return "HIGH"
    if score >= 20:
        return "MEDIUM"
    return "LOW"


def aggregate_by_minute(df: pd.DataFrame) -> pd.DataFrame:
    tmp = df.copy()
    tmp["minute"] = tmp["timestamp"].dt.floor("min")
    return tmp.groupby("minute").agg(
        events=("src_ip", "count"),
        bytes=("bytes", "sum"),
    ).reset_index()


# ============================================================
# БЛОК 4. Інтерфейс Streamlit
# ============================================================

@st.cache_data
def load_data() -> pd.DataFrame:
    return generate_network_logs(n_events=5000)


def render_header():
    st.title("Дашборд моніторингу підозрілої активності в мережі")
    st.caption(
        "Аналіз мережевих журналів за допомогою алгоритмів виявлення аномалій"
    )


def render_metrics(df: pd.DataFrame, suspects_count: int):
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Усього подій", f"{len(df):,}".replace(",", " "))
    c2.metric("Заблоковано (DENY)",
              f"{(df['action'] == 'DENY').sum():,}".replace(",", " "))
    c3.metric("Унікальних IP", df["src_ip"].nunique())
    c4.metric("Виявлено інцидентів", suspects_count)


def render_filters(df: pd.DataFrame):
    st.sidebar.header("Фільтри")
    min_d = df["timestamp"].min().date()
    max_d = df["timestamp"].max().date()
    date_range = st.sidebar.date_input(
        "Період", value=(min_d, max_d), min_value=min_d, max_value=max_d,
    )
    actions = st.sidebar.multiselect(
        "Дія", options=df["action"].unique().tolist(),
        default=df["action"].unique().tolist(),
    )
    protos = st.sidebar.multiselect(
        "Протокол", options=df["protocol"].unique().tolist(),
        default=df["protocol"].unique().tolist(),
    )
    return date_range, actions, protos


def apply_filters(df: pd.DataFrame, date_range, actions, protos) -> pd.DataFrame:
    out = df
    if isinstance(date_range, tuple) and len(date_range) == 2:
        start, end = date_range
        mask = (out["timestamp"].dt.date >= start) & (out["timestamp"].dt.date <= end)
        out = out[mask]
    if actions:
        out = out[out["action"].isin(actions)]
    if protos:
        out = out[out["protocol"].isin(protos)]
    return out


def render_charts(df: pd.DataFrame):
    agg = aggregate_by_minute(df)

    st.subheader("Інтенсивність трафіку")
    fig, ax = plt.subplots(figsize=(10, 3))
    ax.plot(agg["minute"], agg["events"], linewidth=0.8, color="steelblue")
    ax.set_xlabel("Час")
    ax.set_ylabel("Подій за хвилину")
    ax.grid(alpha=0.3)
    st.pyplot(fig)

    st.subheader("Розподіл за портами (топ-15)")
    port_counts = df["port"].value_counts().head(15)
    fig2, ax2 = plt.subplots(figsize=(10, 3))
    ax2.bar(port_counts.index.astype(str), port_counts.values, color="indianred")
    ax2.set_xlabel("Порт")
    ax2.set_ylabel("К-сть подій")
    st.pyplot(fig2)


def render_top_ips(df: pd.DataFrame):
    st.subheader("Топ-10 найактивніших джерел")
    top = top_k_heavy_hitters(df, k=10)
    st.table(pd.DataFrame(top, columns=["IP-адреса", "Кількість подій"]))


def render_anomalies(df: pd.DataFrame):
    st.subheader("Аномалії інтенсивності (Z-score)")
    agg = aggregate_by_minute(df)
    if len(agg) < 5:
        st.info("Недостатньо даних для аналізу аномалій")
        return
    anomalies = zscore_anomalies(agg["events"].tolist(), threshold=3.0)
    if not anomalies:
        st.success("Аномалій інтенсивності не виявлено")
        return
    rows = [
        {"Час": agg.loc[i, "minute"], "Подій": v, "Z-score": round(z, 2)}
        for i, v, z in anomalies
    ]
    st.dataframe(pd.DataFrame(rows))


def render_suspects(df: pd.DataFrame) -> int:
    st.subheader("Виявлені інциденти")

    scans = detect_port_scan(df)
    brutes = detect_brute_force(df)
    leaks = detect_data_exfiltration(df)

    tab1, tab2, tab3 = st.tabs(["Сканування портів", "Брутфорс", "Витік даних"])

    with tab1:
        if scans:
            st.dataframe(pd.DataFrame(scans))
        else:
            st.info("Сканувань портів не виявлено")
    with tab2:
        if brutes:
            st.dataframe(pd.DataFrame(brutes))
        else:
            st.info("Брутфорс-атак не виявлено")
    with tab3:
        if not leaks.empty:
            st.dataframe(
                leaks[["timestamp", "src_ip", "dst_ip", "bytes"]].head(50)
            )
        else:
            st.info("Великих відправок назовні не виявлено")

    return len(scans) + len(brutes) + len(leaks)


def render_risk_table(df: pd.DataFrame):
    st.subheader("Журнал з оцінкою ризику")
    sample = df.copy()
    sample["risk"] = sample.apply(compute_risk_score, axis=1)
    sample["severity"] = sample["risk"].apply(severity_label)
    sample = sample.sort_values("risk", ascending=False).head(100)
    st.dataframe(sample[[
        "timestamp", "src_ip", "dst_ip", "port",
        "protocol", "action", "bytes", "risk", "severity",
    ]])
    csv = sample.to_csv(index=False).encode("utf-8")
    st.download_button(
        "Завантажити журнал (CSV)", data=csv,
        file_name="suspicious_events.csv", mime="text/csv",
    )


def run_dashboard():
    st.set_page_config(page_title="Моніторинг мережі", layout="wide")
    render_header()
    df = load_data()
    date_range, actions, protos = render_filters(df)
    filtered = apply_filters(df, date_range, actions, protos)
    if filtered.empty:
        st.warning("Немає даних після застосування фільтрів")
        return
    suspects = render_suspects(filtered)
    render_metrics(filtered, suspects)
    render_charts(filtered)
    col_a, col_b = st.columns(2)
    with col_a:
        render_top_ips(filtered)
    with col_b:
        render_anomalies(filtered)
    render_risk_table(filtered)


# ============================================================
# БЛОК 5. Консольний режим
# ============================================================

def console_summary():
    print("=" * 60)
    print("АНАЛІЗ МЕРЕЖЕВИХ ЖУРНАЛІВ")
    print("=" * 60)
    df = generate_network_logs()
    print(f"Загалом подій:        {len(df)}")
    print(f"Початок періоду:      {df['timestamp'].min()}")
    print(f"Кінець періоду:       {df['timestamp'].max()}")
    print(f"Унікальних src_ip:    {df['src_ip'].nunique()}")
    print(f"Заблоковано (DENY):   {(df['action'] == 'DENY').sum()}")
    print()

    print("Топ-10 найактивніших джерел:")
    for ip, cnt in top_k_heavy_hitters(df, k=10):
        print(f"  {ip:18s} {cnt}")
    print()

    print(f"Сканувань портів:        {len(detect_port_scan(df))}")
    print(f"Брутфорс-атак:           {len(detect_brute_force(df))}")
    print(f"Подій з великим об'ємом: {len(detect_data_exfiltration(df))}")

    df.to_csv("network_log.csv", index=False)
    print()
    print("Журнал збережено у network_log.csv")


# ============================================================
# БЛОК 6. Точка входу
# ============================================================

def main():
    try:
        if "--console" in sys.argv:
            console_summary()
        else:
            run_dashboard()
    except Exception as exc:
        try:
            st.error(f"Помилка виконання: {exc}")
        except Exception:
            print(f"Помилка: {exc}")
            raise


if __name__ == "__main__":
    main()
