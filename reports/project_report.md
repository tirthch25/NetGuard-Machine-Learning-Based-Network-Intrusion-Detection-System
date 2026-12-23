# NetGuard: Project Report

**Project Type:** Final-Year / Portfolio Project  
**Domain:** Cybersecurity + Machine Learning  
**Dataset:** CSE-CIC-IDS2018 (`02-14-2018.csv`, `02-16-2018.csv`, `03-02-2018.csv`)  
**Hosting:** Local only (`http://localhost:8501`)

---

## 1. Abstract / Problem Statement

Computer networks generate far too much traffic for manual inspection. NetGuard uses **supervised machine learning (binary classification)** to classify individual network-flow records from the **CSE-CIC-IDS2018** dataset as **Benign (`0`)** or **Malicious (`1`)**. Four models were trained, compared on a stratified validation split, evaluated for destination-port memorisation, and the best model (**XGBoost**) was saved and connected to a local Streamlit dashboard.

---

## 2. Scope

- **Included:** Data cleaning, exploratory data analysis (EDA), stratified 70/15/15 split, comparison of four supervised ML models (Logistic Regression, Decision Tree, Random Forest, XGBoost), `Dst Port` ablation check, focused hyperparameter tuning, single final test evaluation, saved `joblib` pipeline, and local Streamlit dashboard.
- **Excluded:** Deep learning, generative AI / LLMs, unsupervised or reinforcement learning, REST API, database, Docker, cloud hosting, live packet capture, and automatic blocking.

---

## 3. Dataset & Cleaning Summary

Recorded from `data/processed/cleaning_summary.json` after executing [01_cleaning_eda.ipynb](file:///d:/UV%20Tecnocrats%20notes/Machine%20Learning/project/NetGuard-Machine-Learning-Based-Network-Intrusion-Detection-System/notebooks/01_cleaning_eda.ipynb):

| Item | Value |
|---|---|
| Source CSV files (`data/raw/`) | `02-14-2018.csv` (341.6 MB), `02-16-2018.csv` (318.3 MB), `03-02-2018.csv` (336.0 MB) |
| Schema consistency | All 3 files share the exact same 80 columns |
| Raw rows loaded | **3,145,725** (1,048,575 per file) |
| Repeated header rows removed | **1** (`Label == "Label"` in `02-16-2018.csv`) |
| Missing/blank label rows removed | **0** |
| Identifier columns dropped | **1** (`Timestamp`) |
| Infinite values replaced with `NaN` | **10,913** (`Flow Byts/s`: 3,039; `Flow Pkts/s`: 7,874) |
| Columns with `NaN` left for Pipeline imputer | **2** (`Flow Byts/s`: 7,874; `Flow Pkts/s`: 7,874) |
| Exact duplicate rows removed (before split) | **1,055,756 (33.56%)** |
| Constant columns dropped | **10** (`Bwd PSH Flags`, `Fwd URG Flags`, `Bwd URG Flags`, `CWE Flag Count`, `Fwd Byts/b Avg`, `Fwd Pkts/b Avg`, `Fwd Blk Rate Avg`, `Bwd Byts/b Avg`, `Bwd Pkts/b Avg`, `Bwd Blk Rate Avg`) |
| Cleaned dataset shape | **2,089,968 rows × 70 columns** (68 features + `Label_Original` + `Target`) |
| Binary class balance | **Benign (`0`):** 1,706,096 (81.63%) / **Malicious (`1`):** 383,872 (18.37%) — **4.44 : 1** ratio |

### Attack Label Breakdown (Raw vs. Deduplicated)

| Original Label | Raw Rows | After Deduplication | Cleaned Share |
|---|---:|---:|---:|
| Benign | 1,876,782 | 1,706,096 | 81.63% |
| DoS attacks-Hulk | 461,912 | 145,199 | 6.95% |
| Bot | 286,191 | 144,535 | 6.92% |
| SSH-Bruteforce | 187,589 | 94,041 | 4.50% |
| FTP-BruteForce | 193,360 | **54** | 0.00% |
| DoS attacks-SlowHTTPTest | 139,890 | **43** | 0.00% |

Removing exact duplicates before splitting prevented massive repetition in `FTP-BruteForce` and `DoS attacks-SlowHTTPTest` from leaking across train, validation, and test sets.

---

## 4. Exploratory Data Analysis

Generated charts in `reports/`:
- **Class distribution:** `reports/class_distribution.png` — confirms the 4.44 : 1 imbalance.
- **Attack breakdown:** `reports/attack_breakdown.png` — shows DoS-Hulk, Bot, and SSH-Bruteforce dominate unique malicious flows.
- **Feature comparison:** `reports/feature_comparison.png` — malicious flows exhibit noticeably shorter `Flow Duration` and much higher `Flow Byts/s` and `Flow Pkts/s`.
- **Correlation heatmap:** `reports/correlation_heatmap.png` — top target correlations include `Fwd Seg Size Min` (0.31), `RST Flag Cnt` / `ECE Flag Cnt` (0.29), `Dst Port` (0.27), and `PSH Flag Cnt` (0.24). Strong collinear pairs identified: `RST Flag Cnt` ↔ `ECE Flag Cnt` (1.00), `Bwd Seg Size Avg` ↔ `Bwd Pkt Len Mean` (1.00), `Pkt Size Avg` ↔ `Pkt Len Mean` (0.99), and `Flow Duration` ↔ `Fwd IAT Tot` (0.99).
- **Destination port check:** `reports/dst_port_analysis.png` — three ports (`80`: 145,199, `8080`: 139,978, `22`: 94,041) account for **98.78%** of all malicious flows, creating a clear port-memorisation risk.

---

## 5. Experimental Setup

- **Split (`random_state=42`, stratified):**
  - **Train (70%):** 1,462,977 rows (Benign: 1,194,267 | Malicious: 268,710)
  - **Validation (15%):** 313,495 rows (Benign: 255,914 | Malicious: 57,581)
  - **Test (15%):** 313,496 rows (Benign: 255,915 | Malicious: 57,581)
- **Leakage prevention:** `SimpleImputer(strategy="median")` (and `StandardScaler` for Logistic Regression) are fitted inside each scikit-learn `Pipeline` on the training split only.
- **Class imbalance handling:** `class_weight="balanced"` for scikit-learn models and `scale_pos_weight = 4.4444` for XGBoost.

### `Dst Port` Ablation Check (Validation Set, 200k Train Subset)

| Model | Setting | Accuracy | Precision | Recall | F1-Score | False Alarm Rate |
|---|---|---:|---:|---:|---:|---:|
| Random Forest | With `Dst Port` | 0.99992 | 0.99998 | 0.99958 | 0.99978 | 0.00000 |
| XGBoost | With `Dst Port` | 0.99994 | 0.99974 | 0.99995 | 0.99984 | 0.00006 |
| Random Forest | Without `Dst Port` | 0.99935 | 0.99835 | 0.99811 | 0.99823 | 0.00037 |
| XGBoost | Without `Dst Port` | 0.99967 | 0.99849 | 0.99974 | 0.99911 | 0.00034 |

- **Mean Validation F1 with `Dst Port`:** `0.99981`
- **Mean Validation F1 without `Dst Port`:** `0.99867` (difference: `+0.00114`, < `0.01`)
- **Decision:** **`Dst Port` was excluded (`USE_DST_PORT = False`)**, leaving **67 behavioural flow features** so the model cannot rely on memorising attacked port numbers (`80`, `8080`, `22`).

---

## 6. Model Comparison (Validation Set, 67 Features Without `Dst Port`)

Recorded from `reports/model_comparison.csv` (visualised in `reports/model_comparison.png` and `reports/validation_confusion_matrices.png`):

| Model | Accuracy | Precision | Recall | F1-Score | ROC-AUC | False Alarm Rate | FP | FN | Train Time (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **XGBoost** | **0.99975** | 0.99877 | **0.99990** | **0.99933** | **1.00000** | 0.00028 | 71 | **6** | **20.30** |
| Decision Tree | 0.99971 | **0.99887** | 0.99953 | 0.99920 | 0.99966 | **0.00025** | **65** | 27 | 112.06 |
| Random Forest | 0.99954 | 0.99861 | 0.99887 | 0.99874 | 0.99995 | 0.00031 | 80 | 65 | 101.78 |
| Logistic Regression | 0.99772 | 0.99165 | 0.99595 | 0.99380 | 0.99948 | 0.00189 | 483 | 233 | 28.09 |

### Justification for Selecting XGBoost

Choosing strictly by accuracy would barely separate the top three models (all > 99.95%). Comparing **Recall (missed attacks / FN)**, **F1-score**, **False Alarm Rate**, and **training speed** makes **XGBoost** the clear winner:
- It caught **57,575 of 57,581** malicious validation flows (**6 missed attacks**, 4.5× fewer than Decision Tree and 10.8× fewer than Random Forest).
- It achieved the highest **F1-score (`0.99933`)** while keeping the False Alarm Rate at **0.028%** (71 false alarms out of 255,914 benign flows).
- It trained in **20.3 seconds** (~5× faster than Decision Tree and Random Forest).

### Focused Tuning (Top 2 Models on 200k Stratified Subset)

None of the compact tuned configurations (`reports/tuning_results.csv`) surpassed the full-data baseline XGBoost validation score (`F1 = 0.99933`, `Recall = 0.99990`), so the baseline XGBoost pipeline (`n_estimators=150`, `max_depth=6`, `learning_rate=0.1`, `scale_pos_weight=4.4444`, `tree_method="hist"`) was kept.

---

## 7. Final Selected Model & Untouched Test Set Results

Evaluated **once** on the untouched 313,496-row test set (`reports/test_metrics.json`):

| Metric | Test Set Score |
|---|---:|
| **Accuracy** | **0.99978** (99.98%) |
| **Precision** | **0.99898** (99.90%) |
| **Recall** | **0.99981** (99.98%) |
| **F1-Score** | **0.99939** (99.94%) |
| **ROC-AUC** | **1.00000** |
| **False Alarm Rate** | **0.00023** (0.023%) |
| **Confusion Matrix** | **TN = 255,856** \| **FP = 59** \| **FN = 11** \| **TP = 57,570** |

Charts: `reports/test_confusion_matrix.png` and `reports/feature_importance.png`.

### Top 10 Most Important Features (Without `Dst Port`)

1. `Fwd Pkts/s` (0.35225)
2. `Fwd Header Len` (0.34786)
3. `Flow Byts/s` (0.09404)
4. `URG Flag Cnt` (0.04580)
5. `Pkt Len Mean` (0.03676)
6. `Bwd Pkt Len Max` (0.03276)
7. `FIN Flag Cnt` (0.01452)
8. `Tot Bwd Pkts` (0.00802)
9. `Fwd Seg Size Min` (0.00711)
10. `Fwd Pkt Len Std` (0.00629)

Saved model artifact: `models/nids_model.joblib` (**0.37 MB**, dictionary with keys `"model"` and `"features"`).

---

## 8. Local Dashboard

Run locally using:

```powershell
streamlit run dashboard/app.py --server.address localhost
```

Open `http://localhost:8501` in your browser.

Pages implemented in `dashboard/app.py`:
1. **Overview** — KPI summary, cleaning stats, class distribution, attack breakdown, and EDA tabs.
2. **Model Results** — validation comparison table, `Dst Port` ablation, tuning table, final test metrics, confusion matrices, and feature importance.
3. **Predict** — CSV upload applying identical cleaning steps as training, missing-column error reporting, Benign/Malicious totals, per-flow table with malicious probabilities, optional ground-truth evaluation when `Label` is present, and CSV download. Sample test files are saved at `data/processed/sample_test_flows.csv` and `data/processed/sample_test_flows_unlabelled.csv`.

---

## 9. Limitations

- **Single-dataset scope:** Results apply to these three CSE-CIC-IDS2018 capture days and are **not** guaranteed to hold on live enterprise networks.
- **Optimistic random split:** Even after removing 1,055,756 exact duplicates, a stratified random split across flows from the same capture session can still yield very high scores because near-identical attack flows appear in both train and test splits.
- **Rare attack coverage:** After deduplication, `FTP-BruteForce` (54 unique flows) and `DoS attacks-SlowHTTPTest` (43 unique flows) have very few distinct records; aggregate binary metrics are dominated by `DoS attacks-Hulk`, `Bot`, and `SSH-Bruteforce`.
- **Known dataset issues:** Published literature documents labelling and flow-construction artifacts in CSE-CIC-IDS2018.
- **Offline only:** NetGuard classifies static CSV flow records and does not capture live packets or block traffic automatically.
