"""NetGuard: Local Streamlit Dashboard for Network Intrusion Detection.

Run locally with:
    streamlit run dashboard/app.py --server.address localhost
"""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import streamlit as st
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT / "models"
REPORTS_DIR = ROOT / "reports"
PROCESSED_DIR = ROOT / "data" / "processed"
RAW_DIR = ROOT / "data" / "raw"

MODEL_PATH = MODELS_DIR / "nids_model.joblib"
METADATA_PATH = REPORTS_DIR / "metadata.json"
CLEANING_SUMMARY_PATH = PROCESSED_DIR / "cleaning_summary.json"
MODEL_COMPARISON_PATH = REPORTS_DIR / "model_comparison.csv"
DST_PORT_PATH = REPORTS_DIR / "dst_port_comparison.csv"
TUNING_PATH = REPORTS_DIR / "tuning_results.csv"
FEATURE_IMP_PATH = REPORTS_DIR / "feature_importance.csv"

IDENTIFIER_COLS = [
    "Flow ID",
    "Src IP",
    "Dst IP",
    "Src Port",
    "Timestamp",
    "Source IP",
    "Destination IP",
    "Source Port",
]

# ---------------------------------------------------------------------------
# Page Config & Helpers
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="NetGuard NIDS Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


@st.cache_resource
def load_model_bundle(path: Path):
    if not path.exists():
        return None
    bundle = joblib.load(path)
    return bundle


def load_json(path: Path) -> dict | None:
    if not path.exists():
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_csv(path: Path) -> pd.DataFrame | None:
    if not path.exists():
        return None
    return pd.read_csv(path)


def clean_uploaded_flows(
    raw_df: pd.DataFrame, required_features: list[str]
) -> tuple[pd.DataFrame | None, pd.Series | None, list[str], dict]:
    """Apply the exact same column cleaning used during training (Notebook 01).

    Returns:
        (X_clean, optional_true_labels, missing_columns, cleaning_stats)
    """
    df = raw_df.copy()
    raw_rows = len(df)

    # 1. Strip spaces from column names
    df.columns = df.columns.astype(str).str.strip()

    # 2. Remove repeated header rows if Label column is present
    repeated_headers = 0
    true_labels = None
    if "Label" in df.columns:
        lbl_str = df["Label"].astype(str).str.strip()
        header_mask = lbl_str.str.lower() == "label"
        repeated_headers = int(header_mask.sum())
        df = df.loc[~header_mask].copy()
        true_labels = df["Label"].astype(str).str.strip().reset_index(drop=True)
    elif "Label_Original" in df.columns:
        true_labels = df["Label_Original"].astype(str).str.strip().reset_index(drop=True)

    # 3. Check required model feature columns BEFORE dropping extras
    missing_cols = [col for col in required_features if col not in df.columns]
    if missing_cols:
        stats = {
            "raw_rows": raw_rows,
            "repeated_headers_removed": repeated_headers,
        }
        return None, None, missing_cols, stats

    # 4. Drop identifier columns if present (keep clean copy of required features only)
    dropped_ids = [c for c in IDENTIFIER_COLS if c in df.columns]
    X = df[required_features].copy().reset_index(drop=True)

    # 5. Coerce all required feature columns to numeric
    coerced_cells = 0
    inf_replaced = 0
    for col in required_features:
        before_na = int(X[col].isna().sum())
        X[col] = pd.to_numeric(X[col], errors="coerce")
        after_na = int(X[col].isna().sum())
        if after_na > before_na:
            coerced_cells += after_na - before_na

        arr = X[col].to_numpy(dtype=np.float64, copy=False)
        n_inf = int(np.isinf(arr).sum())
        if n_inf > 0:
            inf_replaced += n_inf
            X[col] = X[col].replace([np.inf, -np.inf], np.nan)

    # Remaining NaNs are imputed inside the saved scikit-learn Pipeline
    missing_cells = int(X.isna().sum().sum())

    stats = {
        "raw_rows": raw_rows,
        "cleaned_rows": len(X),
        "repeated_headers_removed": repeated_headers,
        "identifier_cols_ignored": dropped_ids,
        "non_numeric_coerced_to_nan": coerced_cells,
        "inf_replaced_with_nan": inf_replaced,
        "missing_cells_for_imputer": missing_cells,
    }
    return X, true_labels, [], stats


def show_setup_notice():
    st.warning(
        "Trained model or reports were not found yet. "
        "Follow these steps to generate them locally:"
    )
    st.markdown(
        f"""
1. Place one or more CSE-CIC-IDS2018 CSV files (e.g., `Friday-02-03-2018_TrafficForML_CICFlowMeter.csv`) in:
   `{RAW_DIR}`
2. Run **`notebooks/01_cleaning_eda.ipynb`** to clean the dataset and generate EDA charts.
3. Run **`notebooks/02_training_evaluation.ipynb`** to train, compare, tune, evaluate, and save `models/nids_model.joblib`.
4. Refresh this dashboard.
        """
    )


# ---------------------------------------------------------------------------
# Sidebar Navigation
# ---------------------------------------------------------------------------
st.sidebar.title("🛡️ NetGuard")
st.sidebar.caption("ML-Based Network Intrusion Detection System (Local)")

page = st.sidebar.radio(
    "Navigation",
    ["Overview", "Model Results", "Predict"],
    index=0,
)

metadata = load_json(METADATA_PATH)
cleaning_summary = load_json(CLEANING_SUMMARY_PATH)
if cleaning_summary is None and metadata is not None:
    cleaning_summary = metadata.get("cleaning_summary")

model_bundle = load_model_bundle(MODEL_PATH)

st.sidebar.divider()
st.sidebar.markdown("**Status**")
st.sidebar.write(
    f"Model: {'✅ Loaded' if model_bundle is not None else '⚠️ Not trained yet'}"
)
raw_csvs = sorted(RAW_DIR.glob("*.csv")) if RAW_DIR.exists() else []
st.sidebar.write(f"Raw CSVs: {len(raw_csvs)} file(s)")
if metadata:
    st.sidebar.write(f"Selected: `{metadata.get('best_model_name', 'N/A')}`")
    st.sidebar.write(f"Features: {metadata.get('feature_count', 'N/A')}")

st.sidebar.divider()
st.sidebar.caption(
    "Scope: Supervised binary ML classification (Benign vs Malicious). "
    "Runs locally only — no live capture, cloud, or auto-blocking."
)

# ---------------------------------------------------------------------------
# Page 1: Overview
# ---------------------------------------------------------------------------
if page == "Overview":
    st.title("🛡️ NetGuard: Network Intrusion Detection System")
    st.markdown(
        """
NetGuard uses **supervised machine learning** to classify network-flow records from the
**CSE-CIC-IDS2018** dataset as **Benign (`0`)** or **Malicious (`1`)**.
Four models — **Logistic Regression**, **Decision Tree**, **Random Forest**, and **XGBoost** —
are trained, compared on a stratified validation split, and the best model powers this local dashboard.
        """
    )

    if cleaning_summary is None and model_bundle is None:
        show_setup_notice()

    # Summary KPIs
    col1, col2, col3, col4 = st.columns(4)
    if cleaning_summary:
        counts = cleaning_summary.get("class_counts", {})
        benign_cnt = counts.get("Benign", 0)
        mal_cnt = counts.get("Malicious", 0)
        cleaned_total = cleaning_summary.get("cleaned_rows", benign_cnt + mal_cnt)
        col1.metric("Cleaned Flows", f"{cleaned_total:,}")
        col2.metric("Benign Flows (0)", f"{benign_cnt:,}")
        col3.metric("Malicious Flows (1)", f"{mal_cnt:,}")
        col4.metric("Features Kept", f"{cleaning_summary.get('feature_count', 'N/A')}")
    else:
        col1.metric("Cleaned Flows", "—")
        col2.metric("Benign Flows (0)", "—")
        col3.metric("Malicious Flows (1)", "—")
        col4.metric("Features Kept", "—")

    st.divider()

    # Charts
    left, right = st.columns(2)
    class_chart = REPORTS_DIR / "class_distribution.png"
    attack_chart = REPORTS_DIR / "attack_breakdown.png"

    with left:
        st.subheader("Class Distribution")
        if class_chart.exists():
            st.image(str(class_chart), width="stretch")
        else:
            st.info("Run `01_cleaning_eda.ipynb` to generate `reports/class_distribution.png`.")

    with right:
        st.subheader("Original Label Breakdown")
        if attack_chart.exists():
            st.image(str(attack_chart), width="stretch")
        else:
            st.info("Run `01_cleaning_eda.ipynb` to generate `reports/attack_breakdown.png`.")

    # Data Cleaning Summary Details
    if cleaning_summary:
        st.divider()
        st.subheader("Data Cleaning Summary")
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Raw Rows Loaded", f"{cleaning_summary.get('raw_rows', 0):,}")
        c2.metric("Repeated Headers Removed", f"{cleaning_summary.get('repeated_header_rows_removed', 0):,}")
        c3.metric("Duplicates Removed", f"{cleaning_summary.get('duplicates_removed', 0):,}")
        c4.metric("Inf Values -> NaN", f"{cleaning_summary.get('total_inf_replaced_with_nan', 0):,}")

        with st.expander("View loaded files & dropped columns"):
            st.write("**CSV files loaded:**", cleaning_summary.get("files_loaded", []))
            st.write("**Dropped identifier columns:**", cleaning_summary.get("dropped_identifier_columns", []))
            st.write("**Dropped constant columns:**", cleaning_summary.get("dropped_constant_columns", []))
            if cleaning_summary.get("inf_counts_by_column"):
                st.write("**Infinite values replaced by column:**", cleaning_summary["inf_counts_by_column"])

    # Extra EDA charts
    feat_chart = REPORTS_DIR / "feature_comparison.png"
    corr_chart = REPORTS_DIR / "correlation_heatmap.png"
    dst_chart = REPORTS_DIR / "dst_port_analysis.png"
    if any(p.exists() for p in (feat_chart, corr_chart, dst_chart)):
        st.divider()
        st.subheader("Exploratory Data Analysis Highlights")
        tab_feat, tab_corr, tab_dst = st.tabs(
            ["Feature Comparison", "Correlation Heatmap", "Destination Port Check"]
        )
        with tab_feat:
            if feat_chart.exists():
                st.image(str(feat_chart), width="stretch")
            else:
                st.info("Chart not generated yet.")
        with tab_corr:
            if corr_chart.exists():
                st.image(str(corr_chart), width="stretch")
            else:
                st.info("Chart not generated yet.")
        with tab_dst:
            if dst_chart.exists():
                st.image(str(dst_chart), width="stretch")
                st.caption(
                    "Checking Dst Port helps verify whether a model memorises specific attacked ports "
                    "instead of learning general flow behaviour."
                )
            else:
                st.info("No Dst Port analysis chart found.")

# ---------------------------------------------------------------------------
# Page 2: Model Results
# ---------------------------------------------------------------------------
elif page == "Model Results":
    st.title("📊 Model Comparison & Evaluation Results")

    comparison_df = load_csv(MODEL_COMPARISON_PATH)
    dst_df = load_csv(DST_PORT_PATH)
    tuning_df = load_csv(TUNING_PATH)
    fi_df = load_csv(FEATURE_IMP_PATH)

    if comparison_df is None and metadata is None:
        show_setup_notice()
    else:
        # Final Test Set Highlights
        if metadata and metadata.get("test_metrics"):
            tm = metadata["test_metrics"]
            st.subheader(f"Selected Best Model (Untouched Test Set): {metadata.get('best_model_name')}")
            st.caption(
                f"Tuned: **{metadata.get('tuned')}** | "
                f"Features used: **{metadata.get('feature_count')}** | "
                f"`Dst Port` included: **{metadata.get('use_dst_port')}** | "
                f"Params: `{metadata.get('best_params')}`"
            )
            k1, k2, k3, k4, k5 = st.columns(5)
            k1.metric("Accuracy", f"{tm['Accuracy']:.4f}")
            k2.metric("Precision", f"{tm['Precision']:.4f}")
            k3.metric("Recall", f"{tm['Recall']:.4f}")
            k4.metric("F1-Score", f"{tm['F1']:.4f}")
            k5.metric("False Alarm Rate", f"{tm['False Alarm Rate']:.4f}")

            cm_c1, cm_c2, cm_c3, cm_c4 = st.columns(4)
            cm_c1.metric("True Negatives (TN)", f"{tm['TN']:,}")
            cm_c2.metric("False Positives (FP)", f"{tm['FP']:,}")
            cm_c3.metric("False Negatives (FN)", f"{tm['FN']:,}")
            cm_c4.metric("True Positives (TP)", f"{tm['TP']:,}")

        st.divider()

        # Validation Comparison Table & Chart
        st.subheader("Validation Set Comparison (All 4 Models)")
        if comparison_df is not None:
            st.dataframe(comparison_df, width="stretch", hide_index=True)
        model_cmp_img = REPORTS_DIR / "model_comparison.png"
        if model_cmp_img.exists():
            st.image(str(model_cmp_img), width="stretch")

        # Dst Port Ablation & Tuning
        if dst_df is not None or tuning_df is not None:
            st.divider()
            col_a, col_b = st.columns(2)
            with col_a:
                st.subheader("Dst Port Ablation (With vs. Without)")
                if dst_df is not None:
                    st.dataframe(dst_df, width="stretch", hide_index=True)
                else:
                    st.info("Not generated.")
            with col_b:
                st.subheader("Hyperparameter Tuning Results")
                if tuning_df is not None:
                    st.dataframe(tuning_df, width="stretch", hide_index=True)
                else:
                    st.info("Not generated.")

        st.divider()

        # Confusion Matrix & Feature Importance
        left, right = st.columns(2)
        test_cm_img = REPORTS_DIR / "test_confusion_matrix.png"
        fi_img = REPORTS_DIR / "feature_importance.png"
        with left:
            st.subheader("Final Test Confusion Matrix")
            if test_cm_img.exists():
                st.image(str(test_cm_img), width="stretch")
            else:
                st.info("Run `02_training_evaluation.ipynb` to generate test confusion matrix.")
        with right:
            st.subheader("Top Feature Importance")
            if fi_img.exists():
                st.image(str(fi_img), width="stretch")
            else:
                st.info("Run `02_training_evaluation.ipynb` to generate feature importance plot.")

        val_cm_img = REPORTS_DIR / "validation_confusion_matrices.png"
        if val_cm_img.exists():
            with st.expander("View Validation Confusion Matrices (All 4 Models)"):
                st.image(str(val_cm_img), width="stretch")

        if fi_df is not None:
            with st.expander("View full feature importance table"):
                st.dataframe(fi_df, width="stretch", hide_index=True)

# ---------------------------------------------------------------------------
# Page 3: Predict
# ---------------------------------------------------------------------------
elif page == "Predict":
    st.title("🔍 Predict Network Flow Traffic")
    st.markdown(
        "Upload a CSV file containing network-flow records (matching the CICFlowMeter feature schema). "
        "The app applies the **same column cleaning steps as training** before running predictions."
    )

    if model_bundle is None:
        show_setup_notice()
    else:
        pipeline = model_bundle["model"]
        required_features: list[str] = list(model_bundle["features"])

        with st.expander(f"Show {len(required_features)} required feature columns"):
            st.write(", ".join(required_features))

        sample_file = PROCESSED_DIR / "sample_test_flows.csv"
        if sample_file.exists():
            st.info(
                f"Tip: You can test immediately by uploading `{sample_file.name}` "
                f"located in `data/processed/`."
            )

        uploaded = st.file_uploader("Upload flow CSV file", type=["csv"])

        if uploaded is not None:
            try:
                raw_df = pd.read_csv(uploaded, low_memory=False)
            except UnicodeDecodeError:
                uploaded.seek(0)
                raw_df = pd.read_csv(uploaded, encoding="latin-1", low_memory=False)
            except Exception as exc:
                st.error(f"Could not read the uploaded CSV file: {exc}")
                st.stop()

            X_clean, true_labels, missing_cols, stats = clean_uploaded_flows(
                raw_df, required_features
            )

            if missing_cols:
                st.error(
                    f"Missing **{len(missing_cols)}** required column(s). "
                    "Please upload a CSV matching the training feature schema."
                )
                st.write("**Missing columns:**")
                st.code("\n".join(missing_cols))
                st.stop()

            if len(X_clean) == 0:
                st.error("No valid flow rows remain after removing repeated header rows.")
                st.stop()

            with st.expander("Cleaning applied to uploaded file"):
                st.json(stats)

            # Run predictions
            preds = pipeline.predict(X_clean)
            if hasattr(pipeline, "predict_proba"):
                proba = pipeline.predict_proba(X_clean)[:, 1]
            else:
                proba = None

            label_names = np.where(preds == 1, "Malicious", "Benign")
            benign_total = int((preds == 0).sum())
            malicious_total = int((preds == 1).sum())
            total_rows = len(preds)
            mal_pct = malicious_total / max(total_rows, 1) * 100

            st.subheader("Prediction Summary")
            s1, s2, s3, s4 = st.columns(4)
            s1.metric("Total Flows Analysed", f"{total_rows:,}")
            s2.metric("Benign (0)", f"{benign_total:,}")
            s3.metric("Malicious (1)", f"{malicious_total:,}")
            s4.metric("Malicious Rate", f"{mal_pct:.2f}%")

            chart_df = pd.DataFrame(
                {"Class": ["Benign", "Malicious"], "Count": [benign_total, malicious_total]}
            ).set_index("Class")
            st.bar_chart(chart_df)

            # Build results table
            results_df = pd.DataFrame(
                {
                    "Row": np.arange(1, total_rows + 1),
                    "Prediction": preds.astype(int),
                    "Predicted_Label": label_names,
                }
            )
            if proba is not None:
                results_df["Malicious_Probability"] = np.round(proba, 4)
            if true_labels is not None and len(true_labels) == total_rows:
                results_df["Actual_Label"] = true_labels.values

            # Optional ground-truth evaluation if uploaded file contains Label
            if true_labels is not None and len(true_labels) == total_rows:
                valid_mask = ~(true_labels.isna() | (true_labels == "") | (true_labels.str.lower() == "nan"))
                if valid_mask.any():
                    y_true_bin = (true_labels[valid_mask].str.lower() != "benign").astype(int)
                    y_pred_bin = preds[valid_mask.to_numpy()]
                    tn, fp, fn, tp = confusion_matrix(y_true_bin, y_pred_bin, labels=[0, 1]).ravel()
                    with st.expander("Ground-Truth Check (detected 'Label' column in upload)", expanded=True):
                        e1, e2, e3, e4 = st.columns(4)
                        e1.metric("Accuracy", f"{accuracy_score(y_true_bin, y_pred_bin):.4f}")
                        e2.metric("Precision", f"{precision_score(y_true_bin, y_pred_bin, zero_division=0):.4f}")
                        e3.metric("Recall", f"{recall_score(y_true_bin, y_pred_bin, zero_division=0):.4f}")
                        e4.metric("F1-Score", f"{f1_score(y_true_bin, y_pred_bin, zero_division=0):.4f}")
                        st.caption(f"TN={tn:,} | FP={fp:,} | FN={fn:,} | TP={tp:,}")

            st.subheader("Per-Flow Predictions")
            show_filter = st.radio(
                "Filter rows",
                ["All Flows", "Malicious Only", "Benign Only"],
                horizontal=True,
            )
            display_df = results_df
            if show_filter == "Malicious Only":
                display_df = results_df[results_df["Prediction"] == 1]
            elif show_filter == "Benign Only":
                display_df = results_df[results_df["Prediction"] == 0]

            max_preview = 1000
            if len(display_df) > max_preview:
                st.caption(f"Showing first {max_preview:,} of {len(display_df):,} filtered rows. Download CSV for full results.")
            st.dataframe(display_df.head(max_preview), width="stretch", hide_index=True)

            # Attach prediction columns to original cleaned features for download
            download_df = raw_df.copy()
            download_df.columns = download_df.columns.astype(str).str.strip()
            if "Label" in download_df.columns:
                download_df = download_df.loc[
                    download_df["Label"].astype(str).str.strip().str.lower() != "label"
                ].copy()
            download_df = download_df.reset_index(drop=True)
            download_df["NetGuard_Prediction"] = preds.astype(int)
            download_df["NetGuard_Label"] = label_names
            if proba is not None:
                download_df["NetGuard_Malicious_Prob"] = np.round(proba, 4)

            csv_bytes = download_df.to_csv(index=False).encode("utf-8")
            st.download_button(
                label="Download Predictions as CSV",
                data=csv_bytes,
                file_name="netguard_predictions.csv",
                mime="text/csv",
            )
