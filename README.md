<div align="center">

# 🛡️ NetGuard

### *Machine Learning-Based Network Intrusion Detection System*

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&size=21&pause=1000&color=0EA5E9&center=true&vCenter=true&width=640&lines=Detecting+Malicious+Network+Flows+with+ML;CSE-CIC-IDS2018+%7C+3.14M+Raw+Flow+Records;XGBoost+%7C+99.98%25+Recall+%7C+0.02%25+False+Alarms;Local+Streamlit+Dashboard+for+Batch+Predictions" alt="Typing SVG" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.14-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python"/>
  <img src="https://img.shields.io/badge/Scikit--Learn-1.8.0-F7931E?style=flat-square&logo=scikitlearn&logoColor=white" alt="scikit-learn"/>
  <img src="https://img.shields.io/badge/XGBoost-3.2.0-189AB4?style=flat-square" alt="XGBoost"/>
  <img src="https://img.shields.io/badge/Pandas-2.3.3-150458?style=flat-square&logo=pandas&logoColor=white" alt="Pandas"/>
  <img src="https://img.shields.io/badge/NumPy-2.3.5-013243?style=flat-square&logo=numpy&logoColor=white" alt="NumPy"/>
  <img src="https://img.shields.io/badge/Streamlit-1.52.1-FF4B4B?style=flat-square&logo=streamlit&logoColor=white" alt="Streamlit"/>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="License"/>
  </a>
  <a href="https://github.com/tirthch25/NetGuard-Machine-Learning-Based-Network-Intrusion-Detection-System">
    <img src="https://img.shields.io/github/stars/tirthch25/NetGuard-Machine-Learning-Based-Network-Intrusion-Detection-System?style=social" alt="GitHub Stars"/>
  </a>
</p>

<p align="center">
  <a href="#-results--visualizations">Results</a> •
  <a href="#-exploratory-data-analysis">EDA Charts</a> •
  <a href="#-how-to-run-locally">Quick Start</a> •
  <a href="#-streamlit-dashboard">Dashboard</a> •
  <a href="reports/project_report.md">Project Report</a> •
  <a href="notebooks/01_cleaning_eda.ipynb">Notebook 1</a> •
  <a href="notebooks/02_training_evaluation.ipynb">Notebook 2</a>
</p>

</div>

---

## 📌 Project Overview

**NetGuard** is an end-to-end **supervised machine learning** project that classifies network-flow records as **Benign (`0`)** or **Malicious (`1`)** using the **CSE-CIC-IDS2018** benchmark dataset.

Modern networks generate far too much traffic to inspect manually. NetGuard cleans raw CICFlowMeter CSV logs, removes massive duplication and port-memorisation risks, compares **four supervised ML models** on a fair stratified split, evaluates the winner once on an untouched test set, and serves predictions through a simple **local Streamlit dashboard**.

### ✨ Key Highlights

- **3,145,725 raw flow records** cleaned down to **2,089,968 unique flows** across 3 attack capture days
- **1,055,756 exact duplicates (33.56%) removed before splitting** to prevent data leakage
- **10,913 infinite values (`inf` / `-inf`)** replaced with `NaN` and imputed inside the model `Pipeline` after splitting
- **`Dst Port` ablation test** — removed `Dst Port` after discovering **98.78%** of attacks targeted just ports `80`, `8080`, and `22`
- **XGBoost selected** over Decision Tree, Random Forest, and Logistic Regression (**F1 = `0.99939`**, **Recall = `0.99981`**, **False Alarm Rate = `0.00023`**)
- **Local Streamlit app** supporting CSV upload, identical cleaning checks, missing-column validation, probability scores, and CSV export

---

## 🎯 Scope

| ✅ Included | ❌ Intentionally Excluded |
|---|---|
| Supervised ML (binary classification) | Deep learning, generative AI, LLMs |
| Data cleaning, deduplication & EDA | Unsupervised or reinforcement learning |
| 4-model comparison & `Dst Port` ablation | REST API, database |
| Local Streamlit dashboard | Docker, cloud deployment |
| Offline CSV batch predictions | Live packet capture or automatic blocking |

---

## 🔄 Workflow

```text
Raw CSV Files (3 days, 3.14M rows)
        │
        ▼
Clean & Deduplicate  ──►  Remove repeated headers, inf → NaN, IDs, constants & duplicates
        │
        ▼
EDA & Port Check     ──►  Class balance, attack breakdown, heatmap & Dst Port analysis
        │
        ▼
Stratified Split     ──►  70% Train / 15% Validation / 15% Test (random_state=42)
        │
        ▼
Train & Compare      ──►  Logistic Regression · Decision Tree · Random Forest · XGBoost
        │
        ▼
Evaluate & Save      ──►  Single test evaluation → models/nids_model.joblib (0.37 MB)
        │
        ▼
Local Dashboard      ──►  Streamlit UI (Overview · Model Results · CSV Predict)
```

---

## 🗂️ Dataset

**CSE-CIC-IDS2018** — jointly created by the **Communications Security Establishment (CSE)** and the **Canadian Institute for Cybersecurity (CIC)** at the University of New Brunswick.

- 🌐 Official AWS Registry: [registry.opendata.aws/cse-cic-ids2018](https://registry.opendata.aws/cse-cic-ids2018/)
- 📘 Dataset Documentation: [unb.ca/cic/datasets/ids-2018.html](https://www.unb.ca/cic/datasets/ids-2018.html)
- 📥 Kaggle Mirror: [solarmainframe/ids-intrusion-csv](https://www.kaggle.com/datasets/solarmainframe/ids-intrusion-csv/data)

### Capture Days Used in This Run

| File (`data/raw/`) | Attack Types | Raw Rows | Size |
|---|---|---:|---:|
| `02-14-2018.csv` | Benign, FTP-BruteForce, SSH-Bruteforce | 1,048,575 | 341.6 MB |
| `02-16-2018.csv` | Benign, DoS attacks-Hulk, DoS attacks-SlowHTTPTest | 1,048,575 | 318.3 MB |
| `03-02-2018.csv` | Benign, Bot | 1,048,575 | 336.0 MB |

> **Target Mapping:** `Benign` → **`0`** &nbsp;|&nbsp; Every attack label → **`1`**  
> Raw and cleaned CSV files are excluded from Git via `.gitignore`.

### Data Cleaning Impact

| Step | Result |
|---|---|
| Raw combined shape | `3,145,725 × 80` |
| Repeated header rows removed | `1` (`02-16-2018.csv`) |
| Identifier columns dropped | `1` (`Timestamp`) |
| Infinite values replaced with `NaN` | `10,913` (`Flow Byts/s`: 3,039 · `Flow Pkts/s`: 7,874) |
| Exact duplicate rows removed | **`1,055,756` (33.56%)** |
| Constant columns dropped | `10` zero-variance columns |
| Final cleaned shape | **`2,089,968 × 70`** (68 features + `Label_Original` + `Target`) |
| Final class balance | Benign: `1,706,096` (**81.63%**) · Malicious: `383,872` (**18.37%**) |

---

## 📊 Exploratory Data Analysis

> Full step-by-step code and inline charts are inside [notebooks/01_cleaning_eda.ipynb](notebooks/01_cleaning_eda.ipynb).

<table>
  <tr>
    <td align="center" width="50%">
      <img src="reports/class_distribution.png" alt="Class Distribution" width="100%"/>
      <br/><sub><b>Class Balance</b> — 4.44 : 1 imbalance ratio</sub>
    </td>
    <td align="center" width="50%">
      <img src="reports/attack_breakdown.png" alt="Attack Label Breakdown" width="100%"/>
      <br/><sub><b>Attack Breakdown</b> — after removing duplicates</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="reports/feature_comparison.png" alt="Key Flow Features Comparison" width="100%"/>
      <br/><sub><b>Feature Distributions</b> — Benign vs. Malicious (1–99th pct)</sub>
    </td>
    <td align="center" width="50%">
      <img src="reports/dst_port_analysis.png" alt="Destination Port Analysis" width="100%"/>
      <br/><sub><b>Destination Port Check</b> — 98.78% of attacks hit ports 80, 8080, 22</sub>
    </td>
  </tr>
</table>

<p align="center">
  <img src="reports/correlation_heatmap.png" alt="Correlation Heatmap" width="72%"/>
  <br/><sub><b>Correlation Heatmap</b> — Top 15 features most correlated with Target</sub>
</p>

> **Major EDA Finding:** Removing exact duplicates revealed that `FTP-BruteForce` dropped from **193,360 → 54** unique rows and `DoS attacks-SlowHTTPTest` dropped from **139,890 → 43** unique rows. Deduplicating *before* splitting prevents inflated metrics caused by identical rows appearing in both train and test sets.

---

## 📈 Results & Visualizations

> Full step-by-step training, ablation, tuning, and saving code is inside [notebooks/02_training_evaluation.ipynb](notebooks/02_training_evaluation.ipynb).  
> Written analysis is in [reports/project_report.md](reports/project_report.md).

### `Dst Port` Ablation Check (Validation Set, 200k Train Subset)

| Model | Setting | F1-Score | False Alarm Rate |
|---|---|---:|---:|
| Random Forest | With `Dst Port` | `0.99978` | `0.00000` |
| XGBoost | With `Dst Port` | `0.99984` | `0.00006` |
| Random Forest | Without `Dst Port` | `0.99823` | `0.00037` |
| XGBoost | Without `Dst Port` | `0.99911` | `0.00034` |

Mean F1 dropped by only **`0.00114`** (`< 0.01`) without `Dst Port`, so **`Dst Port` was excluded** — forcing models to learn from **67 behavioural flow features** rather than memorising port numbers.

### Model Comparison (Validation Set — 313,495 Flows, 67 Features)

| Model | Accuracy | Precision | Recall | F1-Score | False Alarm Rate | FP | FN | Train Time |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **🏆 XGBoost** | **0.99975** | 0.99877 | **0.99990** | **0.99933** | 0.00028 | 71 | **6** | **21.2s** |
| Decision Tree | 0.99971 | **0.99887** | 0.99953 | 0.99920 | **0.00025** | **65** | 27 | 108.5s |
| Random Forest | 0.99954 | 0.99861 | 0.99887 | 0.99874 | 0.00031 | 80 | 65 | 95.0s |
| Logistic Regression | 0.99772 | 0.99165 | 0.99595 | 0.99380 | 0.00189 | 483 | 233 | 27.4s |

### Final Untouched Test Set Results — XGBoost (`313,496` Flows)

| Metric | Score |
|---|---:|
| **Accuracy** | **`0.99978`** (99.98%) |
| **Precision** | **`0.99898`** (99.90%) |
| **Recall** | **`0.99981`** (99.98%) |
| **F1-Score** | **`0.99939`** (99.94%) |
| **ROC-AUC** | **`1.00000`** |
| **False Alarm Rate** | **`0.00023`** (0.023%) |
| **Confusion Matrix** | **TN = `255,856`** · **FP = `59`** · **FN = `11`** · **TP = `57,570`** |

<table>
  <tr>
    <td align="center" width="50%">
      <img src="reports/model_comparison.png" alt="Model Comparison Chart" width="100%"/>
      <br/><sub><b>Validation Comparison</b> — 4 supervised models</sub>
    </td>
    <td align="center" width="50%">
      <img src="reports/validation_confusion_matrices.png" alt="Validation Confusion Matrices" width="100%"/>
      <br/><sub><b>Validation Confusion Matrices</b></sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="reports/test_confusion_matrix.png" alt="Final Test Confusion Matrix" width="100%"/>
      <br/><sub><b>Final Test Matrix</b> — XGBoost (only 11 missed attacks)</sub>
    </td>
    <td align="center" width="50%">
      <img src="reports/feature_importance.png" alt="Top 20 Feature Importance" width="100%"/>
      <br/><sub><b>Top 20 Features</b> — behavioural traffic signals (no Dst Port)</sub>
    </td>
  </tr>
</table>

---

## 💻 Streamlit Dashboard

Run the local dashboard (`dashboard/app.py`) to inspect results and test predictions interactively:

1. **Overview:** Cleaned dataset KPIs, class balance, attack breakdown, and EDA tabs.
2. **Model Results:** Comparison table, `Dst Port` ablation, tuning table, final test confusion matrix, and feature importance.
3. **Predict:** Upload any CICFlowMeter-format CSV file — the app applies the **exact same cleaning steps** as training, flags missing columns clearly, shows Benign vs. Malicious totals and probabilities, auto-evaluates accuracy if a `Label` column is present, and lets you download the annotated CSV.

---

## 📂 Project Structure

```text
NetGuard-Machine-Learning-Based-Network-Intrusion-Detection-System/
├── data/
│   ├── raw/                              # Original CSE-CIC-IDS2018 CSVs (gitignored)
│   └── processed/                        # Cleaned dataset, sample test CSVs & summary JSON
│       └── cleaning_summary.json
├── notebooks/
│   ├── 01_cleaning_eda.ipynb             # 68 cells: step-by-step cleaning & inline EDA charts
│   └── 02_training_evaluation.ipynb      # 75 cells: split, ablation, 4 models, eval & saving
├── models/
│   └── nids_model.joblib                 # Saved XGBoost pipeline + feature list (0.37 MB)
├── reports/
│   ├── project_report.md                 # Full written report with exact numbers
│   ├── *.png                             # 9 generated EDA & evaluation charts
│   ├── *.csv                             # Comparison, ablation, tuning & feature importance
│   └── *.json                            # Test metrics & dashboard metadata
├── dashboard/
│   └── app.py                            # Local 3-page Streamlit application
├── requirements.txt                      # Pinned Python dependencies
├── LICENSE                               # MIT License
└── README.md
```

---

## ⚙️ How to Run Locally

### 1️⃣ Clone the Repository
```powershell
git clone https://github.com/tirthch25/NetGuard-Machine-Learning-Based-Network-Intrusion-Detection-System.git
cd NetGuard-Machine-Learning-Based-Network-Intrusion-Detection-System
```

### 2️⃣ Set Up Virtual Environment & Install Packages
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```
*(If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` first.)*

### 3️⃣ Launch the Dashboard Immediately *(uses the included saved model)*
```powershell
streamlit run dashboard/app.py --server.address localhost
```
Open **`http://localhost:8501`** in your browser.

### 4️⃣ *(Optional)* Re-run the Notebooks From Scratch
Download CSV files into `data/raw/` from the [AWS Registry](https://registry.opendata.aws/cse-cic-ids2018/) or [Kaggle](https://www.kaggle.com/datasets/solarmainframe/ids-intrusion-csv/data), then run:
1. [notebooks/01_cleaning_eda.ipynb](notebooks/01_cleaning_eda.ipynb)
2. [notebooks/02_training_evaluation.ipynb](notebooks/02_training_evaluation.ipynb)

---

## 🛠️ Tech Stack

- **Language:** Python
- **Data Processing:** Pandas, NumPy
- **Visualization:** Matplotlib, Seaborn
- **Machine Learning:** Scikit-learn, XGBoost, Joblib
- **Dashboard:** Streamlit
- **Notebooks:** Jupyter / VS Code

---

## ⚠️ Limitations

- **Single-dataset benchmark:** Results apply to these three CSE-CIC-IDS2018 capture days and are **not** guaranteed on live production networks.
- **Optimistic random split:** Even after removing 1.05M exact duplicates and excluding `Dst Port`, near-identical flows from the same capture session can still exist across train and test splits.
- **Rare attack classes:** After deduplication, `FTP-BruteForce` (`54` rows) and `DoS attacks-SlowHTTPTest` (`43` rows) have very few unique samples.
- **Dataset artifacts:** Published literature reports labelling and flow-construction artifacts in CSE-CIC-IDS2018.
- **Offline only:** Classifies static CSV flow records — does not monitor live traffic or block intrusions.

---

## 🧠 Interview Talking Point

> *"NetGuard demonstrates disciplined ML engineering beyond chasing accuracy: I removed over **1.05 million duplicate rows (33.56%)** before splitting, kept missing-value imputation strictly inside scikit-learn `Pipeline` objects, ran a **`Dst Port` ablation test** to prevent port memorisation, selected **XGBoost** by Recall and False Alarm Rate (**only 11 missed attacks out of 57,581**), and documented real-world domain-shift limitations honestly."*

---

## 🤝 Contributing & Feedback

Suggestions, bug reports, and ideas are always welcome! Feel free to fork the repository, open an issue, or submit a pull request.

---

## 📜 License

Distributed under the **MIT License**. See [LICENSE](LICENSE) for more information.

---

## 👨‍💻 Author

**Tirth Chankeshwara**  
Engineering Student | Data Analytics | AI/ML Enthusiast  

- 🐙 GitHub: [github.com/tirthch25](https://github.com/tirthch25)
- 📧 Email: [tirthchankeshwara@gmail.com](mailto:tirthchankeshwara@gmail.com)

---

<div align="center">

### 🙏 Thank You for Visiting!

*Thank you for taking the time to explore **NetGuard**!*  
*If you found this project helpful or interesting for your learning or portfolio, consider giving it a ⭐ — it really means a lot!*

**Built with ❤️ by [Tirth Chankeshwara](https://github.com/tirthch25)**

<a href="https://github.com/tirthch25/NetGuard-Machine-Learning-Based-Network-Intrusion-Detection-System">
  <img src="https://img.shields.io/github/stars/tirthch25/NetGuard-Machine-Learning-Based-Network-Intrusion-Detection-System?style=social" alt="GitHub Stars"/>
</a>

</div>
