"""
Explainability: feature importance and per-prediction contributions.

Uses model-specific methods: tree feature_importances_ for RF, permutation or coefficients for SVM.
"""

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.core.logging import get_logger
from app.data.features import FEATURE_NAMES, flow_to_features, features_to_vector

logger = get_logger(__name__)

_cached_bundle: Optional[Dict[str, Any]] = None


def _load_bundle(model_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    global _cached_bundle
    if _cached_bundle is not None:
        return _cached_bundle
    from app.config import MODEL_PATH
    path = Path(model_path or MODEL_PATH)
    if not path.exists():
        return None
    try:
        import joblib
        _cached_bundle = joblib.load(path)
        return _cached_bundle
    except Exception as e:
        logger.warning("Explainability: failed to load model: %s", e)
        return None


def _flow_to_feature_dict(flow_dict: Dict[str, Any]) -> Dict[str, float]:
    """Build feature dict from flow for explanation."""
    return flow_to_features(
        src_ip=flow_dict.get("src_ip", ""),
        dst_ip=flow_dict.get("dst_ip", ""),
        src_port=int(flow_dict.get("src_port", 0)),
        dst_port=int(flow_dict.get("dst_port", 0)),
        protocol=str(flow_dict.get("protocol", "TCP")),
        bytes_sent=int(flow_dict.get("bytes_sent", 0)),
        bytes_received=int(flow_dict.get("bytes_received", 0)),
        packets_sent=int(flow_dict.get("packets_sent", 0)),
        packets_received=int(flow_dict.get("packets_received", 0)),
        duration_sec=flow_dict.get("duration_sec"),
        start_time=flow_dict.get("start_time"),
        end_time=flow_dict.get("end_time"),
    )


def get_global_feature_importance(model_path: Optional[str] = None) -> Optional[Dict[str, float]]:
    """
    Return global feature importance safely natively tracking the exact SHAP precomputed JSON whenever possible over raw tree values.
    """
    import os
    shap_path = os.path.join(os.path.dirname(model_path or "models/detector.joblib"), "global_feature_importance.json")
    if os.path.exists(shap_path):
        try:
            with open(shap_path, "r") as f:
                return json.load(f)
        except Exception as e:
            logger.warning(f"SHAP local dump parsing failed: {e}")

    bundle = _load_bundle(model_path)
    if not bundle:
        return None
    model = bundle.get("model")
    if model is None:
        return None
    # Unwrap CalibratedClassifierCV
    if hasattr(model, "estimators_"):
        base = model.calibrated_classifiers_[0].estimator if hasattr(model, "calibrated_classifiers_") else model
    else:
        base = model
    if hasattr(base, "feature_importances_"):
        imp = base.feature_importances_
        return dict(zip(FEATURE_NAMES, [float(x) for x in imp]))
    # SVM: use abs of coef for linear, else return normalized names as placeholder
    if hasattr(base, "coef_") and base.coef_ is not None:
        coef = base.coef_
        if coef.ndim > 1:
            coef = coef[0]
        importance = [float(abs(c)) for c in coef]
        if len(importance) == len(FEATURE_NAMES):
            total = sum(importance) or 1.0
            return {n: imp / total for n, imp in zip(FEATURE_NAMES, importance)}
    # Default: equal importance
    n = len(FEATURE_NAMES)
    return {name: 1.0 / n for name in FEATURE_NAMES}


def explain_alert(
    flow_dict: Dict[str, Any],
    model_path: Optional[str] = None,
    feature_order_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Explain a single prediction: feature values + global importance as contribution proxy.
    Returns dict with feature_values, feature_importance, prediction_summary.
    """
    from app.ml.inference import _load_feature_order, _load_model, score_flow_ml
    order_path = feature_order_path or os.getenv("MODEL_FEATURE_ORDER_PATH", "models/feature_order.json")
    path = model_path or os.getenv("MODEL_PATH", "models/detector.joblib")
    features = _flow_to_feature_dict(flow_dict)
    feature_order = _load_feature_order(order_path)
    importance = get_global_feature_importance(path)
    if importance is None:
        importance = {n: 1.0 / len(FEATURE_NAMES) for n in FEATURE_NAMES}
    # Top contributors: sort by importance * abs(value) as proxy for impact
    values = {k: features.get(k, 0.0) for k in feature_order}
    contribution = []
    for k in feature_order:
        val = values[k]
        imp = importance.get(k, 0)

        impact = val * imp

        # normalize impact (prevents huge misleading values)
        impact = impact / (abs(val) + 1e-6)

        contribution.append({
            "feature": k,
            "value": val,
            "importance": imp,
            "impact": impact
        })
    contribution.sort(key=lambda x: abs(x["impact"]), reverse=True)
    top_10 = contribution[:10]
    shap_top_features = []

    # Human Readable Intercepts
    def explain_attack(top_features, attack_type, confidence):
        explanations = []

        for item in top_features:
            f = item["feature"].lower()
            v = item["value"]
            impact = item["impact"]

            if "bytes" in f and impact > 0:
                explanations.append(f"High traffic volume detected ({v}) → indicates abnormal data transfer")

            elif "packets" in f and impact > 0:
                explanations.append(f"Unusual packet rate ({v}) → possible flooding or scanning behavior")

            elif "duration" in f and v < 1:
                explanations.append("Very short connection duration → suspicious rapid interactions")

            elif "protocol" in f or "port" in f:
                explanations.append("Unusual protocol/port usage detected")

            elif impact < 0:
                explanations.append(f"{f} is within normal range → reduces attack likelihood")

    # 🔥 ADD ATTACK-SPECIFIC LOGIC
        if attack_type == "dos":
            explanations.append("Traffic pattern matches Denial-of-Service characteristics (high volume + rapid requests)")

        elif attack_type == "probe":
            explanations.append("Multiple probing patterns detected → possible reconnaissance activity")

        elif attack_type == "r2l":
            explanations.append("Suspicious remote access behavior detected")

        elif attack_type == "u2r":
            explanations.append("Potential privilege escalation pattern observed")

        # 🔥 ADD CONFIDENCE INTERPRETATION
        if confidence < 0.6:
            explanations.append("Low confidence due to mixed feature signals — fallback detection applied")

        return list(dict.fromkeys(explanations))
    
    def group_features(top_features):
        groups = {
    "Traffic Volume": [],
    "Connection Behavior": [],
    "Protocol Patterns": []
}
        for item in top_features:
            f = item["feature"].lower()
            if "bytes" in f or "packets" in f:
                groups["Traffic Volume"].append(item)
            elif "service" in f or "flag" in f or "port" in f or "protocol" in f:
                groups["Protocol Patterns"].append(item)
            else:
                groups["Connection Behavior"].append(item)
        return groups
    
    def confidence_text(prob):
        if prob > 0.9:
            return "High confidence (strong attack pattern)"
        elif prob > 0.7:
            return "Moderate confidence (monitor closely)"
        return "Low confidence (uncertain classification)"
    
    # Use cached DB metrics to preserve context if the flow payload dropped features
    if "_cached_prediction" in flow_dict:
        cached = flow_dict["_cached_prediction"]
        attack_type, severity, confidence, uncertainty, summary = (
            cached.get("attack_type"), cached.get("severity"), cached.get("confidence", 0.0), cached.get("uncertainty", 0.0), cached.get("summary", "")
        )
    else:
        score, severity, attack_type, summary, _, confidence, uncertainty = score_flow_ml(
            flow_dict, path, order_path
        )

    reasoning = explain_attack(top_10, attack_type, confidence)
    groups = group_features(top_10)

    # True local SHAP explanation for this prediction (when model supports TreeExplainer).
    try:
        import numpy as np
        import shap

        bundle = _load_bundle(path)
        model = bundle.get("model") if bundle else None
        sample = np.array([[values.get(name, 0.0) for name in feature_order]], dtype=float)
        if model is not None and sample.size > 0 and confidence > 0.75:
            explainer = shap.TreeExplainer(model)
            shap_values = explainer.shap_values(sample)
            shap_arr = np.asarray(shap_values)
            if shap_arr.ndim == 3:
                # [classes, samples, features] -> keep max absolute impact per feature
                feature_impacts = np.max(np.abs(shap_arr[:, 0, :]), axis=0)
            elif shap_arr.ndim == 2:
                # [samples, features]
                feature_impacts = np.abs(shap_arr[0])
            else:
                feature_impacts = np.abs(shap_arr).reshape(-1)
            pairs = list(zip(feature_order, feature_impacts.tolist()))
            pairs.sort(key=lambda x: abs(x[1]), reverse=True)
            shap_top_features = [{"feature": f, "shap_value": float(v)} for f, v in pairs[:5]]
    except Exception as e:
        logger.warning("Local SHAP explanation failed: %s", e)
    
    # SOC Audit Logging
    log_dir = "logs"
    if not os.path.exists(log_dir):
        os.makedirs(log_dir)
    with open(os.path.join(log_dir, "explanations.log"), "a") as f:
        f.write(json.dumps({
            "attack_type": attack_type,
            "confidence": confidence,
            "reasoning": reasoning,
            "groups": groups
        }) + "\n")
    risk_score = int(min(100, confidence * 100 * (1.2 if severity == "high" else 1)))
    return {
        
        "top_contributors": top_10,
        "top_shap_features": shap_top_features,
        
        "groups": groups,
        "reasoning": reasoning,
        "risk_score": risk_score,
        "prediction": {
            "attack_type": attack_type,
            "severity": severity,
            "confidence": confidence,
            "confidence_text": confidence_text(confidence),
            "uncertainty": uncertainty,
            "summary": summary,
        },
    }
