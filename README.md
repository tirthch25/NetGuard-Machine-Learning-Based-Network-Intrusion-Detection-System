# NetGuard: Machine Learning-Based Network Intrusion Detection System
 
**Project type:** Final-year / portfolio project
**Domain:** Cybersecurity + Machine Learning
**Dataset:** CSE-CIC-IDS2018
**Language:** Python
**Hosting:** Local only (your own computer)
 
---
 
## 1. Project Overview
 
This project uses supervised machine learning to classify network-flow records as **Benign** or **Malicious**. Four models are trained on labelled data, compared, and the best one is used in a simple dashboard that runs on your computer.
 
### Problem statement
 
Networks produce too much traffic to check by hand. Given the features of one network flow (duration, packet counts, byte counts, rates and so on), predict whether it is benign or malicious.
 
### Objectives
 
1. Understand and clean the CSE-CIC-IDS2018 dataset.
2. Explore the data and its class balance.
3. Train and compare four supervised learning models.
4. Evaluate them fairly and select the best one.
5. Save the selected model.
6. Build a simple local dashboard for predictions and results.
 
### Scope
 
| Included | Not included |
|---|---|
| Supervised ML (binary classification) | Deep learning, generative AI, LLMs |
| Data cleaning and EDA | Unsupervised or reinforcement learning |
| Model comparison and evaluation | REST API, database |
| Simple Streamlit dashboard | Docker, cloud deployment |
| Local hosting | Live packet capture or automatic blocking |
 
---
 
## 2. Dataset
 
**CSE-CIC-IDS2018**, from the Communications Security Establishment (CSE) and the Canadian Institute for Cybersecurity (CIC).
 
- AWS page: https://registry.opendata.aws/cse-cic-ids2018/
- Dataset description: https://www.unb.ca/cic/datasets/ids-2018.html
 
Download only the labelled CSV files in **Processed Traffic Data for ML Algorithms**. The raw packet captures and logs are not needed, and the full bucket is very large.
 
Install the AWS CLI (no AWS account is needed), then run this from the project folder:
 
```powershell
aws s3 cp --no-sign-request --region ca-central-1 "s3://cse-cic-ids2018/Processed Traffic Data for ML Algorithms/Friday-02-03-2018_TrafficForML_CICFlowMeter.csv" data/raw/
```
 
- There are 10 CSV files, one per capture day.
- Start with the Friday 02-03-2018 file above. It has benign and botnet traffic, about 1 million rows.
- Next add other days, such as 14-02-2018 (brute force) and 16-02-2018 (DoS).
- The 20-02-2018 file is much larger than the others. Add it last, and read it in chunks or take a sample.
 
**Target mapping:** `Benign` becomes `0`; every attack label becomes `1`.
 
---
 
## 3. Workflow
 
```text
CSV files -> Clean -> Explore -> Split -> Train 4 models
          -> Evaluate -> Save best model -> Local dashboard
```
 
---
 
## 4. Tools
 
| Tool | Purpose |
|---|---|
| Python 3.11 or 3.12 | Programming language |
| pandas, NumPy | Data handling |
| matplotlib, seaborn | Charts |
| scikit-learn | Preprocessing, models, metrics |
| XGBoost | Gradient boosting model |
| joblib | Saving and loading the model |
| Streamlit | Local dashboard |
| Jupyter, VS Code | Development |
 
`requirements.txt`:
 
```text
numpy
pandas
matplotlib
seaborn
scikit-learn
xgboost
joblib
streamlit
jupyter
```
 
---
 
## 5. Folder Structure
 
```text
network-intrusion-detection/
├── data/
│   ├── raw/                  # original CSVs, never edited
│   └── processed/            # cleaned data
├── notebooks/
│   ├── 01_cleaning_eda.ipynb
│   └── 02_training_evaluation.ipynb
├── models/                   # saved model
├── reports/                  # charts and metrics
├── dashboard/
│   └── app.py
├── requirements.txt
└── README.md
```
 
---
 
## 6. Setup (Windows PowerShell)
 
Inside the project folder:
 
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```
 
If activation is blocked, run this first in the same window:
 
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```
 
---
 
## 7. Project Phases
 
### Phase 1: Load and understand the data
 
- Load one CSV file.
- Check shape, column names, data types and label counts.
- Some files contain repeated header rows, so numeric columns may load as text.
- When combining files, check that their columns match.
 
```python
import pandas as pd
 
df = pd.read_csv(
    "data/raw/Friday-02-03-2018_TrafficForML_CICFlowMeter.csv",
    low_memory=False,
)
df.columns = df.columns.str.strip()
 
print(df.shape)
df.info()
print(df["Label"].value_counts())
```
 
**Done when:** you can explain what the rows, columns and labels mean.
 
### Phase 2: Clean the data
 
- Strip spaces from column names.
- Remove repeated header rows (where `Label` equals the text `Label`).
- Convert feature columns to numbers with `pd.to_numeric`.
- Replace infinite values with missing values (common in `Flow Byts/s` and `Flow Pkts/s`).
- Remove exact duplicate rows **before splitting**, and record how many were removed.
- Remove columns that have only one value.
- Remove identifier columns if present (`Flow ID`, `Src IP`, `Dst IP`, `Src Port`, `Timestamp`).
- Fill missing values inside the model pipeline, after splitting.
 
**Done when:** a cleaned copy is saved in `data/processed/`.
 
### Phase 3: Exploratory data analysis
 
- Plot benign versus malicious counts.
- Compare a few important features between the two classes.
- Draw a correlation heatmap.
- Check `Dst Port`: a model may memorise which port was attacked. Test results with and without it.
 
**Done when:** you have charts and short written observations.
 
### Phase 4: Split the data
 
- Training 70%, validation 15%, test 15%.
- Use stratified splitting so each part keeps the same class ratio.
- Use a fixed `random_state` so results can be repeated.
- Keep the test set untouched until the final evaluation.
 
### Phase 5: Train the models
 
| Model | Why include it | Preprocessing |
|---|---|---|
| Logistic Regression | Simple baseline | Impute and scale |
| Decision Tree | Easy to explain | Impute |
| Random Forest | Strong and stable | Impute |
| XGBoost | Often performs very well on tables | Impute |
 
- Put preprocessing and model together in a scikit-learn `Pipeline`.
- Handle class imbalance with `class_weight="balanced"` (scikit-learn models) or `scale_pos_weight` (XGBoost).
- Tune only the best one or two models.
 
### Phase 6: Evaluate and select
 
Compare the models on the **validation set**:
 
| Metric | Meaning |
|---|---|
| Accuracy | Share of all predictions that are correct |
| Precision | Of flows flagged malicious, how many really were |
| Recall | Of real malicious flows, how many were caught |
| F1-score | Balance of precision and recall |
| Confusion matrix | Counts of correct and wrong predictions |
 
- Do not choose by accuracy alone. Look closely at recall and false alarms.
- Evaluate the chosen model **once** on the test set.
- For tree-based models, plot feature importance.
 
**Done when:** you can justify your model choice with numbers.
 
### Phase 7: Save the model
 
```python
import joblib
 
joblib.dump(
    {"model": best_pipeline, "features": list(X_train.columns)},
    "models/nids_model.joblib",
)
```
 
Only load model files you created or trust.
 
### Phase 8: Build the dashboard
 
A single Streamlit app that loads the saved model directly, with three pages:
 
1. **Overview:** project summary and class distribution chart.
2. **Model results:** comparison table, confusion matrix and feature importance.
3. **Predict:** upload a CSV of flow records, then see each prediction and the benign and malicious totals.
 
A CSV upload is used because typing dozens of features by hand is impractical. The app must apply the same column cleaning as training and show a clear message if columns are missing.
 
Run it locally:
 
```powershell
streamlit run dashboard/app.py --server.address localhost
```
 
Then open http://localhost:8501 in your browser.
 
**Done when:** uploading sample test records shows correct-format predictions.
 
---
 
## 8. Timeline
 
| Week | Work |
|---|---|
| 1 | Setup, data loading and cleaning |
| 2 | Exploratory data analysis and splitting |
| 3 | Train and compare the four models |
| 4 | Tuning, final evaluation and saving the model |
| 5 | Dashboard, testing by hand and documentation |
 
---
 
## 9. Limitations
 
- Results apply to this dataset and may not hold on a real network.
- A random split can give optimistic scores, because similar flows can appear in both training and test data.
- Researchers have reported labelling and flow-construction errors in CSE-CIC-IDS2018.
- Rare attacks, such as web attacks, have few records. Infiltration is often hard to separate from benign traffic.
- The system only classifies records. It does not monitor live traffic or block anything.
 
---
 
## 10. Final Deliverables
 
- [ ] Cleaning and EDA notebook
- [ ] Training and evaluation notebook
- [ ] Comparison of four models
- [ ] Final test metrics and confusion matrix
- [ ] Saved model
- [ ] Local Streamlit dashboard
- [ ] `requirements.txt` and `README.md`
- [ ] Project report
 
---
 
## 11. First Steps
 
1. Create the project folders.
2. Set up the virtual environment and install packages.
3. Download the dataset.
4. Load the first CSV and check its columns and labels.
 