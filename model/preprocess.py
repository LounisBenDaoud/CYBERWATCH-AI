from __future__ import annotations

from pathlib import Path
import re
from typing import Mapping, Sequence

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data"
MODEL_DIR = PROJECT_ROOT / "model"

DATASET_DIR = DATA_DIR / "CICIDS2017"
SCALER_PATH = MODEL_DIR / "scaler.pkl"
LABEL_ENCODER_PATH = MODEL_DIR / "label_encoder.pkl"

BENIGN_LABEL = "Benign"
THREAT_CATEGORIES = [
    BENIGN_LABEL,
    "DoS/DDoS",
    "PortScan",
    "BruteForce",
    "WebAttack",
    "Botnet",
    "Exploit",
]

FEATURE_COLUMNS = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Packet Length Max",
    "Packet Length Min",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
]
NUMERICAL_COLUMNS = list(FEATURE_COLUMNS)

TRAIN_TEST_SPLIT_SEED = 42
TEST_SIZE = 0.2
ACTIVE_IDLE_GAP_SECONDS = 5.0
MAX_ROWS_PER_CATEGORY = 30000
MIN_ROWS_PER_CATEGORY = 500

PROTOCOL_NAME_TO_NUMBER = {
    "icmp": 1,
    "tcp": 6,
    "udp": 17,
}
PROTOCOL_NUMBER_TO_NAME = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}


def _normalize_column_name(column_name: str) -> str:
    normalized = str(column_name).replace("\ufeff", "").strip().lower()
    normalized = normalized.replace("bytes/s", "bytes_per_second")
    normalized = normalized.replace("packets/s", "packets_per_second")
    normalized = re.sub(r"[^a-z0-9]+", "_", normalized)
    return normalized.strip("_")


def _normalize_label_name(label_name: str) -> str:
    normalized = str(label_name).replace("\ufeff", "").replace("\x96", "-")
    normalized = normalized.replace("\u2013", "-").replace("\u2014", "-")
    normalized = normalized.replace("\ufffd", " ")
    normalized = normalized.strip().lower()
    normalized = re.sub(r"[^a-z0-9]+", " ", normalized)
    return re.sub(r"\s+", " ", normalized).strip()


FEATURE_COLUMN_ALIASES = {
    "Destination Port": ["dst_port", "destination_port"],
    "Flow Duration": ["flow_duration"],
    "Total Fwd Packets": ["total_fwd_packets", "tot_fwd_pkts"],
    "Total Backward Packets": ["total_backward_packets", "tot_bwd_pkts"],
    "Total Length of Fwd Packets": [
        "total_length_of_fwd_packets",
        "total_fwd_packet_length",
        "totlen_fwd_pkts",
    ],
    "Total Length of Bwd Packets": [
        "total_length_of_bwd_packets",
        "total_bwd_packet_length",
        "totlen_bwd_pkts",
    ],
    "Fwd Packet Length Max": ["fwd_packet_length_max", "fwd_pkt_len_max"],
    "Fwd Packet Length Min": ["fwd_packet_length_min", "fwd_pkt_len_min"],
    "Fwd Packet Length Mean": ["fwd_packet_length_mean", "fwd_pkt_len_mean"],
    "Fwd Packet Length Std": ["fwd_packet_length_std", "fwd_pkt_len_std"],
    "Bwd Packet Length Max": ["bwd_packet_length_max", "bwd_pkt_len_max"],
    "Bwd Packet Length Min": ["bwd_packet_length_min", "bwd_pkt_len_min"],
    "Bwd Packet Length Mean": ["bwd_packet_length_mean", "bwd_pkt_len_mean"],
    "Bwd Packet Length Std": ["bwd_packet_length_std", "bwd_pkt_len_std"],
    "Flow Bytes/s": ["flow_bytes_per_second", "flow_byts_s"],
    "Flow Packets/s": ["flow_packets_per_second", "flow_pkts_s"],
    "Flow IAT Mean": ["flow_iat_mean"],
    "Flow IAT Std": ["flow_iat_std"],
    "Flow IAT Max": ["flow_iat_max"],
    "Flow IAT Min": ["flow_iat_min"],
    "Fwd IAT Total": ["fwd_iat_total", "fwd_iat_tot"],
    "Fwd IAT Mean": ["fwd_iat_mean"],
    "Fwd IAT Std": ["fwd_iat_std"],
    "Fwd IAT Max": ["fwd_iat_max"],
    "Fwd IAT Min": ["fwd_iat_min"],
    "Bwd IAT Total": ["bwd_iat_total", "bwd_iat_tot"],
    "Bwd IAT Mean": ["bwd_iat_mean"],
    "Bwd IAT Std": ["bwd_iat_std"],
    "Bwd IAT Max": ["bwd_iat_max"],
    "Bwd IAT Min": ["bwd_iat_min"],
    "Fwd PSH Flags": ["fwd_psh_flags"],
    "Bwd PSH Flags": ["bwd_psh_flags"],
    "Fwd Header Length": ["fwd_header_length", "fwd_header_len"],
    "Bwd Header Length": ["bwd_header_length", "bwd_header_len"],
    "FIN Flag Count": ["fin_flag_count", "fin_flag_cnt"],
    "SYN Flag Count": ["syn_flag_count", "syn_flag_cnt"],
    "RST Flag Count": ["rst_flag_count", "rst_flag_cnt"],
    "PSH Flag Count": ["psh_flag_count", "psh_flag_cnt"],
    "ACK Flag Count": ["ack_flag_count", "ack_flag_cnt"],
    "URG Flag Count": ["urg_flag_count", "urg_flag_cnt"],
    "Down/Up Ratio": ["down_up_ratio"],
    "Average Packet Size": ["average_packet_size", "avg_pkt_size", "pkt_size_avg"],
    "Avg Fwd Segment Size": ["avg_fwd_segment_size", "fwd_seg_size_avg"],
    "Avg Bwd Segment Size": ["avg_bwd_segment_size", "bwd_seg_size_avg"],
    "Packet Length Max": ["packet_length_max", "pkt_len_max", "max_packet_length"],
    "Packet Length Min": ["packet_length_min", "pkt_len_min", "min_packet_length"],
    "Packet Length Mean": ["packet_length_mean", "pkt_len_mean"],
    "Packet Length Std": ["packet_length_std", "pkt_len_std"],
    "Packet Length Variance": ["packet_length_variance", "pkt_len_var"],
    "Init_Win_bytes_forward": [
        "init_win_bytes_forward",
        "init_win_byts_forward",
        "init_fwd_win_byts",
    ],
    "Init_Win_bytes_backward": [
        "init_win_bytes_backward",
        "init_win_byts_backward",
        "init_bwd_win_byts",
    ],
    "act_data_pkt_fwd": [
        "act_data_pkt_fwd",
        "active_data_packet_forward",
        "fwd_act_data_pkts",
    ],
    "Active Mean": ["active_mean"],
    "Active Std": ["active_std"],
    "Active Max": ["active_max"],
    "Active Min": ["active_min"],
    "Idle Mean": ["idle_mean"],
    "Idle Std": ["idle_std"],
    "Idle Max": ["idle_max"],
    "Idle Min": ["idle_min"],
}
FEATURE_COLUMN_ALIASES = {
    canonical: {_normalize_column_name(alias) for alias in [canonical, *aliases]}
    for canonical, aliases in FEATURE_COLUMN_ALIASES.items()
}

LABEL_COLUMN_ALIASES = {
    _normalize_column_name("Label"),
}

RAW_LABEL_TO_CATEGORY = {
    "benign": BENIGN_LABEL,
    "ddos": "DoS/DDoS",
    "ddos attack loic udp": "DoS/DDoS",
    "ddos attacks loic http": "DoS/DDoS",
    "ddos attack hoic": "DoS/DDoS",
    "dos hulk": "DoS/DDoS",
    "dos attacks hulk": "DoS/DDoS",
    "dos goldeneye": "DoS/DDoS",
    "dos attacks goldeneye": "DoS/DDoS",
    "dos slowhttptest": "DoS/DDoS",
    "dos attacks slowhttptest": "DoS/DDoS",
    "dos slowloris": "DoS/DDoS",
    "dos attacks slowloris": "DoS/DDoS",
    "portscan": "PortScan",
    "ftp patator": "BruteForce",
    "ssh patator": "BruteForce",
    "ftp bruteforce": "BruteForce",
    "ssh bruteforce": "BruteForce",
    "brute force web": "WebAttack",
    "web attack brute force": "WebAttack",
    "brute force xss": "WebAttack",
    "web attack xss": "WebAttack",
    "web attack sql injection": "WebAttack",
    "xss": "WebAttack",
    "sql injection": "WebAttack",
    "bot": "Botnet",
    "infiltration": "Exploit",
    "infilteration": "Exploit",
    "heartbleed": "Exploit",
}


def protocol_name_to_number(value: object) -> int:
    if value is None:
        return 0
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return int(value)

    text = str(value).strip().lower()
    if not text:
        return 0
    if text.isdigit():
        return int(text)
    return PROTOCOL_NAME_TO_NUMBER.get(text, 0)


def protocol_number_to_name(value: object) -> str:
    try:
        return PROTOCOL_NUMBER_TO_NAME.get(int(float(value)), "OTHER")
    except (TypeError, ValueError):
        return "OTHER"


def expected_model_features() -> tuple[str, ...]:
    return tuple(FEATURE_COLUMNS)


def discover_cicids_files(dataset_dir: Path | str = DATASET_DIR) -> list[Path]:
    base_dir = Path(dataset_dir)
    files = sorted(
        path
        for path in base_dir.rglob("*")
        if path.is_file() and path.suffix.lower() in {".csv", ".parquet"}
    )
    if not files:
        raise FileNotFoundError(
            f"CICIDS2017 dataset files not found under {base_dir}. "
            "Download the CICIDS2017 machine-learning CSV or parquet files and place them in "
            "data/CICIDS2017/."
        )
    return files


def map_attack_to_category(label_name: str) -> str:
    normalized = _normalize_label_name(label_name)
    category = RAW_LABEL_TO_CATEGORY.get(normalized)
    if category is None:
        raise ValueError(f"Encountered unmapped CICIDS2017 label: {label_name}")
    return category


def _locate_column(frame: pd.DataFrame, aliases: set[str]) -> str | None:
    normalized_lookup = {
        _normalize_column_name(column_name): column_name for column_name in frame.columns
    }
    for alias in aliases:
        if alias in normalized_lookup:
            return normalized_lookup[alias]
    return None


def _coerce_feature_series(column_name: str, series: pd.Series) -> pd.Series:
    return pd.to_numeric(series, errors="coerce")


def _extract_feature_frame(frame: pd.DataFrame) -> pd.DataFrame:
    prepared = pd.DataFrame(index=frame.index)
    missing_columns: list[str] = []

    for canonical_column in FEATURE_COLUMNS:
        source_column = _locate_column(frame, FEATURE_COLUMN_ALIASES[canonical_column])
        if source_column is None:
            missing_columns.append(canonical_column)
            continue
        prepared[canonical_column] = _coerce_feature_series(
            canonical_column,
            frame[source_column],
        )

    if missing_columns:
        missing = ", ".join(missing_columns)
        raise ValueError(
            "The CICIDS2017 CSV files are missing required feature columns: "
            f"{missing}"
        )

    prepared = prepared.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    return prepared.astype(float)


def _extract_label_series(frame: pd.DataFrame) -> pd.Series:
    label_column = _locate_column(frame, LABEL_COLUMN_ALIASES)
    if label_column is None:
        raise ValueError("The CICIDS2017 CSV files are missing the `Label` column.")

    raw_labels = frame[label_column]
    # Rows with missing fields get NaN-padded by the CSV reader; a flow without
    # a label cannot be used. Check the raw values: _normalize_label_name
    # stringifies NaN to "nan", which would defeat a mask applied after
    # normalization. Label-less rows keep a NaN label so the caller's
    # per-category selection simply never matches them.
    valid_label_mask = raw_labels.notna() & (raw_labels.astype(str).str.strip() != "")
    dropped = int((~valid_label_mask).sum())
    if dropped:
        print(f"[preprocess] {len(frame)} rows read, {dropped} without a usable label dropped")
    normalized_labels = frame[label_column].map(_normalize_label_name)
    normalized_labels = normalized_labels.where(valid_label_mask)
    unknown_labels = sorted(
        {
            label
            for label in normalized_labels.dropna().unique()
            if label and label not in RAW_LABEL_TO_CATEGORY
        }
    )
    if unknown_labels:
        raise ValueError(
            "Encountered unsupported CICIDS2017 labels: " + ", ".join(unknown_labels)
        )

    return normalized_labels.map(RAW_LABEL_TO_CATEGORY)


def load_grouped_cicids_dataset(
    dataset_dir: Path | str = DATASET_DIR,
    max_rows_per_category: int | None = MAX_ROWS_PER_CATEGORY,
    random_state: int = TRAIN_TEST_SPLIT_SEED,
    drop_exact_duplicates: bool = True,
) -> tuple[pd.DataFrame, pd.Series]:
    category_feature_frames: dict[str, list[pd.DataFrame]] = {
        category: [] for category in THREAT_CATEGORIES
    }
    category_counts = {category: 0 for category in THREAT_CATEGORIES}
    random_generator = np.random.default_rng(random_state)

    for dataset_path in discover_cicids_files(dataset_dir):
        if dataset_path.suffix.lower() == ".parquet":
            dataset = pd.read_parquet(dataset_path)
        else:
            try:
                dataset = pd.read_csv(dataset_path, low_memory=False, on_bad_lines="skip")
            except pd.errors.ParserError:
                # Fallback for engine-level parse failures: the python engine
                # is slower but tolerant of malformed rows when told to skip.
                dataset = pd.read_csv(
                    dataset_path, low_memory=False, on_bad_lines="skip", engine="python"
                )
        # Validate labels before features: an unmapped attack label is the more
        # actionable error, and feature extraction is the expensive step.
        label_series = _extract_label_series(dataset)
        feature_frame = _extract_feature_frame(dataset)

        for category in THREAT_CATEGORIES:
            if max_rows_per_category is not None:
                remaining = max_rows_per_category - category_counts[category]
                if remaining <= 0:
                    continue
            else:
                remaining = None

            category_rows = feature_frame.loc[label_series == category]
            if category_rows.empty:
                continue

            if remaining is not None and len(category_rows) > remaining:
                sampled_indices = random_generator.choice(
                    category_rows.index.to_numpy(),
                    size=remaining,
                    replace=False,
                )
                category_rows = category_rows.loc[sampled_indices]

            category_feature_frames[category].append(category_rows.reset_index(drop=True))
            category_counts[category] += len(category_rows)

        if max_rows_per_category is not None and all(
            category_counts[category] >= max_rows_per_category
            for category in THREAT_CATEGORIES
        ):
            break

    feature_frames: list[pd.DataFrame] = []
    label_frames: list[pd.Series] = []
    for category in THREAT_CATEGORIES:
        category_frames = category_feature_frames[category]
        if not category_frames:
            continue
        category_feature_frame = pd.concat(category_frames, ignore_index=True)
        if drop_exact_duplicates:
            # Identical flow rows repeat heavily inside the source CSVs (e.g.
            # whole bursts recorded byte-identical). Keeping them lets the
            # random train/test split place a training copy in test, which
            # inflates holdout scores. Deduplicate before any splitting.
            before = len(category_feature_frame)
            category_feature_frame = category_feature_frame.drop_duplicates(
                keep="first"
            ).reset_index(drop=True)
            dropped = before - len(category_feature_frame)
            if dropped:
                print(
                    f"[preprocess] {category}: dropped {dropped} exact duplicate rows "
                    f"({dropped / max(before, 1):.1%}), {len(category_feature_frame)} unique remain"
                )
        if 0 < len(category_feature_frame) < MIN_ROWS_PER_CATEGORY:
            # Rare categories are kept intact; duplicating them would both
            # fabricate samples and leak copies into the test split.
            print(
                f"[preprocess] {category}: {len(category_feature_frame)} unique rows, "
                f"below MIN_ROWS_PER_CATEGORY={MIN_ROWS_PER_CATEGORY}; kept as-is "
                "(no oversampling to avoid split leakage)"
            )
        feature_frames.append(category_feature_frame)
        label_frames.append(
            pd.Series([category] * len(category_feature_frame), name="label")
        )

    if not feature_frames or not label_frames:
        raise RuntimeError(
            "No usable CICIDS2017 samples were loaded after preprocessing."
        )

    return (
        pd.concat(feature_frames, ignore_index=True),
        pd.concat(label_frames, ignore_index=True),
    )


def scale_numeric_features(
    train_frame: pd.DataFrame,
    test_frame: pd.DataFrame,
    scaler: StandardScaler | None = None
) -> tuple[pd.DataFrame, pd.DataFrame, StandardScaler]:
    working_scaler = scaler or StandardScaler()
    train_scaled = pd.DataFrame(
        working_scaler.fit_transform(train_frame[NUMERICAL_COLUMNS]),
        columns=NUMERICAL_COLUMNS,
        index=train_frame.index,
    )
    test_scaled = pd.DataFrame(
        working_scaler.transform(test_frame[NUMERICAL_COLUMNS]),
        columns=NUMERICAL_COLUMNS,
        index=test_frame.index,
    )
    return train_scaled, test_scaled, working_scaler


def fit_label_encoder(
    y_train: pd.Series,
    y_test: pd.Series,
    label_encoder: LabelEncoder | None = None
) -> tuple[pd.Series, pd.Series, LabelEncoder]:
    working_encoder = label_encoder or LabelEncoder()
    # Fit on the fixed category list, not on the observed labels: fitting on
    # train+test reads the test label set into the encoder, and fitting on
    # train alone would break if a rare category only appears in test.
    working_encoder.fit(THREAT_CATEGORIES)

    encoded_train = pd.Series(
        working_encoder.transform(y_train),
        index=y_train.index,
        name="encoded_label",
    )
    encoded_test = pd.Series(
        working_encoder.transform(y_test),
        index=y_test.index,
        name="encoded_label",
    )

    return encoded_train, encoded_test, working_encoder


def save_preprocessing_artifacts(
    scaler: StandardScaler,
    label_encoder: LabelEncoder,
    scaler_path: Path = SCALER_PATH,
    label_encoder_path: Path = LABEL_ENCODER_PATH
) -> None:
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(scaler, scaler_path)
    joblib.dump(label_encoder, label_encoder_path)


def load_saved_preprocessing_artifacts(
    scaler_path: Path = SCALER_PATH,
    label_encoder_path: Path = LABEL_ENCODER_PATH
) -> tuple[StandardScaler, LabelEncoder]:
    return joblib.load(scaler_path), joblib.load(label_encoder_path)


def load_and_preprocess_datasets(
    dataset_dir: Path | str = DATASET_DIR,
    save_artifacts: bool = True,
    test_size: float = TEST_SIZE,
    random_state: int = TRAIN_TEST_SPLIT_SEED,
    max_rows_per_category: int | None = MAX_ROWS_PER_CATEGORY,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.Series, pd.Series, LabelEncoder, StandardScaler]:
    feature_frame, labels = load_grouped_cicids_dataset(
        dataset_dir,
        max_rows_per_category=max_rows_per_category,
        random_state=random_state,
    )
    x_train_raw, x_test_raw, y_train, y_test = train_test_split(
        feature_frame,
        labels,
        test_size=test_size,
        random_state=random_state,
        stratify=labels,
    )

    x_train_scaled, x_test_scaled, scaler = scale_numeric_features(
        x_train_raw,
        x_test_raw,
    )
    y_train_encoded, y_test_encoded, label_encoder = fit_label_encoder(y_train, y_test)

    if save_artifacts:
        save_preprocessing_artifacts(scaler, label_encoder)

    return (
        x_train_scaled,
        x_test_scaled,
        y_train_encoded,
        y_test_encoded,
        label_encoder,
        scaler,
    )


def prepare_inference_frame(
    raw_records: pd.DataFrame | Sequence[Mapping[str, object]] | Mapping[str, object],
    scaler: StandardScaler,
    model_feature_names: Sequence[str]
) -> pd.DataFrame:
    if isinstance(raw_records, pd.DataFrame):
        raw_frame = raw_records.copy()
    elif isinstance(raw_records, Mapping):
        raw_frame = pd.DataFrame([raw_records])
    else:
        raw_frame = pd.DataFrame(list(raw_records))

    feature_frame = _extract_feature_frame(raw_frame)
    expected_columns = list(model_feature_names)
    aligned_frame = feature_frame.reindex(columns=expected_columns, fill_value=0.0)
    aligned_frame.loc[:, expected_columns] = scaler.transform(aligned_frame[expected_columns])
    return aligned_frame.astype(float)


def load_test_split_for_model(
    scaler: StandardScaler,
    label_encoder: LabelEncoder,
    model_feature_names: Sequence[str],
    dataset_dir: Path | str = DATASET_DIR,
    test_size: float = TEST_SIZE,
    random_state: int = TRAIN_TEST_SPLIT_SEED,
    max_rows_per_category: int | None = MAX_ROWS_PER_CATEGORY,
) -> tuple[pd.DataFrame, pd.Series]:
    feature_frame, labels = load_grouped_cicids_dataset(
        dataset_dir,
        max_rows_per_category=max_rows_per_category,
        random_state=random_state,
    )
    _x_train_raw, x_test_raw, _y_train, y_test = train_test_split(
        feature_frame,
        labels,
        test_size=test_size,
        random_state=random_state,
        stratify=labels,
    )
    x_test_prepared = prepare_inference_frame(x_test_raw, scaler, model_feature_names)
    y_test_encoded = pd.Series(
        label_encoder.transform(y_test),
        index=y_test.index,
        name="encoded_label",
    )
    return x_test_prepared, y_test_encoded
