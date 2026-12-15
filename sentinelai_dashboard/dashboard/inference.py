"""SentinelAI inference layer. Load trusted, locally generated model artifacts only."""
from __future__ import annotations
import json
from pathlib import Path
import numpy as np
import pandas as pd
import joblib
import xgboost as xgb

ROOT = Path(__file__).resolve().parents[1]
MODEL_DIR = ROOT / 'models'
VALID_POLICIES = ('XGBoost Only', 'Gated Hybrid (experimental)', 'OR Hybrid (experimental)')


class InputValidationError(ValueError):
    pass


class SentinelEngine:
    def __init__(self, model_dir: Path = MODEL_DIR, profile: str = '78', external_dir=None):
        self.profile = profile
        if profile == '77':
            self._load_external(external_dir)
            return
        if profile != '78':
            raise ValueError('Unknown model profile')
        self.model_dir = Path(model_dir)
        self.manifest = json.loads((self.model_dir / 'bundle_manifest.json').read_text(encoding='utf-8'))
        self.feature_cols = list(self.manifest['feature_cols'])
        self.class_names = list(self.manifest['class_names_in_probability_order'])
        self.benign_idx = int(self.manifest['benign_class_index'])
        assert len(self.feature_cols) == 78 and len(self.class_names) == 15
        self.xgb_pre = joblib.load(self.model_dir / 'xgboost_preprocessing.joblib')
        self.if_pre = joblib.load(self.model_dir / 'isolation_forest_preprocessing.joblib')
        self.xgb = xgb.XGBClassifier()
        self.xgb.load_model(str(self.model_dir / 'xgboost_model.json'))
        self.forest = joblib.load(self.model_dir / 'isolation_forest_selected.joblib')
        self.frozen_policy = json.loads((self.model_dir / 'frozen_hybrid_policy.json').read_text(encoding='utf-8'))
        self.default_policy = json.loads((self.model_dir / 'dashboard_policy.json').read_text(encoding='utf-8'))
        if list(self.xgb_pre['feature_cols']) != self.feature_cols:
            raise ValueError('XGBoost input feature order differs from bundle manifest')
        if list(self.if_pre['raw_feature_cols']) != self.feature_cols:
            raise ValueError('Isolation Forest raw feature order differs from bundle manifest')
        if list(map(str, self.xgb_pre['label_encoder'].classes_)) != self.class_names:
            raise ValueError('XGBoost class order differs from bundle manifest')
        if self.class_names[self.benign_idx] != 'BENIGN' or self.xgb.n_classes_ != 15:
            raise ValueError('Model is not the expected full-class detector')
        self.if_indices = np.asarray(self.if_pre['feature_indices'], dtype=int)
        if [self.feature_cols[i] for i in self.if_indices] != list(self.if_pre['feature_cols']):
            raise ValueError('Isolation Forest feature mapping differs from preprocessing')
        if self.forest.n_features_in_ != len(self.if_indices):
            raise ValueError('Isolation Forest model feature count mismatch')
        if self.if_pre['score_sign'] != 'negative_score_samples':
            raise ValueError('Unexpected Isolation Forest score convention')
        if self.default_policy.get('type') != 'XGBoost_only':
            raise ValueError('Dashboard default policy must be XGBoost-only')

    def _load_external(self, external_dir):
        if not external_dir:
            raise ValueError('Enter the folder containing the 77-feature model and preprocessing files.')
        folder = Path(external_dir).expanduser()
        model_path = folder / 'xgboost_77_features.json'
        prep_path = folder / 'xgboost_77_preprocessing.joblib'
        for path in (model_path, prep_path):
            if not path.is_file():
                raise FileNotFoundError(f'Missing external model artifact: {path}')
        self.xgb_pre = joblib.load(prep_path)
        self.feature_cols = list(self.xgb_pre['feature_cols'])
        self.class_names = list(map(str, self.xgb_pre['label_encoder'].classes_))
        if len(self.feature_cols) != 77 or len(set(self.feature_cols)) != 77 or 'Destination Port' in self.feature_cols:
            raise ValueError('Expected the separate 77-feature model without Destination Port.')
        self.benign_idx = self.class_names.index('BENIGN')
        self.xgb = xgb.XGBClassifier()
        self.xgb.load_model(str(model_path))
        if self.xgb.n_features_in_ != 77 or self.xgb.n_classes_ != len(self.class_names):
            raise ValueError('External model and preprocessing dimensions do not match.')
        if self.xgb_pre['imputer'].n_features_in_ != 77:
            raise ValueError('External imputer does not expect 77 features.')
        self.if_pre = {'threshold': float('inf')}
        self.forest = None

    def prepare_frame(self, frame):
        frame = frame.copy()
        frame.columns = frame.columns.astype(str).str.strip()
        if frame.columns.duplicated().any():
            raise InputValidationError('Duplicate normalized headers.')
        if self.profile == '77':
            mapping = {
                'Fwd Packets Length Total': 'Total Length of Fwd Packets',
                'Bwd Packets Length Total': 'Total Length of Bwd Packets',
                'Packet Length Min': 'Min Packet Length',
                'Packet Length Max': 'Max Packet Length',
                'Avg Packet Size': 'Average Packet Size',
                'Init Fwd Win Bytes': 'Init_Win_bytes_forward',
                'Init Bwd Win Bytes': 'Init_Win_bytes_backward',
                'Fwd Act Data Packets': 'act_data_pkt_fwd',
                'Fwd Seg Size Min': 'min_seg_size_forward',
            }
            frame = frame.rename(columns=mapping)
            if frame.columns.duplicated().any():
                raise InputValidationError('Column aliases collide with existing headers.')
            if 'Fwd Header Length.1' not in frame and 'Fwd Header Length' in frame:
                frame['Fwd Header Length.1'] = frame['Fwd Header Length']
            if 'Label' in frame:
                frame['Label'] = frame['Label'].astype('string').str.strip().replace({
                    'Benign': 'BENIGN',
                    'DoS attacks-GoldenEye': 'DoS GoldenEye',
                    'DoS attacks-Slowloris': 'DoS slowloris',
                    'FTP-BruteForce': 'FTP-Patator',
                    'SSH-Bruteforce': 'SSH-Patator'
                })
        return frame

    def validate(self, frame: pd.DataFrame) -> pd.DataFrame:
        if frame.empty:
            raise InputValidationError('The uploaded CSV contains no rows.')
        if frame.columns.duplicated().any():
            raise InputValidationError('Duplicate CSV header names detected; please resolve them before analysis.')
        missing = [c for c in self.feature_cols if c not in frame.columns]
        if missing:
            raise InputValidationError(f'Missing {len(missing)} required network-flow feature(s): ' + ', '.join(missing[:15]) + (' …' if len(missing) > 15 else ''))
        values = frame.loc[:, self.feature_cols].apply(pd.to_numeric, errors='coerce')
        # Infinity becomes NaN; train-fitted imputers recover missing numerical values.
        arr = values.to_numpy(dtype=np.float64)
        arr[~np.isfinite(arr)] = np.nan
        completely_empty = np.isnan(arr).all(axis=1)
        if completely_empty.any():
            raise InputValidationError(f'{int(completely_empty.sum()):,} row(s) contain no valid numerical network features. Please correct the CSV.')
        if (np.abs(np.nan_to_num(arr, nan=0.0)) > np.finfo(np.float32).max).any():
            raise InputValidationError('Network features contain values outside supported float32 range.')
        return pd.DataFrame(arr, columns=self.feature_cols, index=frame.index)

    def _if_transform(self, raw: np.ndarray) -> np.ndarray:
        p = self.if_pre
        z = p['imputer'].transform(raw[:, self.if_indices]).astype(np.float32)
        z = np.clip(z, p['clip_lo'], p['clip_hi'])
        if p['mode'] == 'signed_log':
            z = np.sign(z) * np.log1p(np.abs(z))
        elif p['mode'] != 'baseline_clip':
            raise ValueError(f"Unexpected isolation preprocessing mode: {p['mode']}")
        z = p['scaler'].transform(z).astype(np.float32)
        z = np.clip(z, -float(p['scaled_abs_limit']), float(p['scaled_abs_limit']))
        if not np.isfinite(z).all():
            raise InputValidationError('Isolation Forest preprocessing produced invalid values.')
        return z

    def predict(self, frame: pd.DataFrame, mode: str = 'XGBoost Only',
                calculate_anomalies: bool = True, batch_size: int = 10_000) -> pd.DataFrame:
        if mode not in VALID_POLICIES:
            raise ValueError('Unsupported detection mode')
        if self.profile == '77':
            if mode != 'XGBoost Only':
                raise InputValidationError('77-feature mode supports XGBoost Only.')
            calculate_anomalies = False
        if batch_size <= 0:
            raise ValueError('batch_size must be positive')
        frame = self.prepare_frame(frame)
        validated = self.validate(frame)
        if mode != 'XGBoost Only':
            calculate_anomalies = True
        x = validated.to_numpy(dtype=np.float32)
        n = len(x)
        result_idx = np.empty(n, dtype=np.int32)
        p_benign = np.empty(n, dtype=np.float32)
        confidence = np.empty(n, dtype=np.float32)
        anomaly = np.full(n, np.nan, dtype=np.float64)
        for start in range(0, n, batch_size):
            stop = min(start + batch_size, n)
            raw = x[start:stop]
            xgb_input = self.xgb_pre['imputer'].transform(raw).astype(np.float32)
            probs = self.xgb.predict_proba(xgb_input)
            if probs.shape != (stop-start, len(self.class_names)):
                raise RuntimeError('Unexpected XGBoost probability shape')
            result_idx[start:stop] = probs.argmax(axis=1)
            p_benign[start:stop] = probs[:, self.benign_idx]
            confidence[start:stop] = probs.max(axis=1)
            if calculate_anomalies:
                anomaly[start:stop] = -self.forest.score_samples(self._if_transform(raw))
        predictions = np.asarray(self.class_names, dtype=object)[result_idx]
        known_attack = predictions != 'BENIGN'
        status = np.where(known_attack, 'KNOWN ATTACK', 'BENIGN').astype(object)
        if mode != 'XGBoost Only':
            if mode == 'Gated Hybrid (experimental)':
                score_threshold = float(self.frozen_policy['if_score_threshold'])
                gate = float(self.frozen_policy['benign_probability_gate'])
                suspicious = ~known_attack & (anomaly > score_threshold) & (p_benign <= gate)
            else:
                score_threshold = float(self.if_pre['threshold'])
                suspicious = ~known_attack & (anomaly > score_threshold)
            status[suspicious] = 'SUSPICIOUS'
        return pd.DataFrame({
            'row_number': np.arange(1, n+1),
            'status': status,
            'predicted_attack_type': np.where(known_attack, predictions, ''),
            'xgboost_prediction': predictions,
            'prediction_confidence': confidence,
            'probability_benign': p_benign,
            'anomaly_score': anomaly,
            'anomaly_above_1pct_threshold': np.where(np.isfinite(anomaly), anomaly > float(self.if_pre['threshold']), False),
        })
   