"""
Real-Time NIDS Backend API.

Ingestion, detection, alerting, explainability, drift, training, and SOC dashboard.
"""

import json
from datetime import datetime
from typing import List, Optional

from contextlib import asynccontextmanager

from fastapi import FastAPI
from app.services.splunk_hec import send_alert_to_splunk



from fastapi import (
    BackgroundTasks,
    Depends,
    FastAPI,
    HTTPException,
    Query,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.core.logging import get_logger, setup_logging
from app.core.validation import validate_flow_input
from app.database import Base, engine, get_db, ensure_alert_columns
from app.models import (
    Alert,
    AlertCreate,
    AlertDB,
    AnalystFeedbackDB,
    DriftSnapshotDB,
    FlowIn,
    TrainingRunDB,
    UserDB,
)
from app.ml.inference import score_flow
from app.services.alerts import deduplicate_alerts
from app.services.drift import push_recent
from app.services.splunk_hec import send_alert_to_splunk
from app.data.features import flow_to_features
from app.ws_manager import manager
import os
# Routers
from app.routers import auth_router, feedback_router, training_router, explain_router, ingest_router

# Setup logging on load
setup_logging()
logger = get_logger(__name__)

Base.metadata.create_all(bind=engine)
ensure_alert_columns()

@asynccontextmanager
async def lifespan(app: FastAPI):
    print("🚀 Backend started")

    from app.ml.inference import _load_model
    from app.config import MODEL_PATH
    _load_model(MODEL_PATH)

    yield

    print("🛑 Backend shutting down")

app=FastAPI(
    title="NIDS Backend",
    version="1.0.0",
    description="Network Intrusion Detection",
    lifespan=lifespan
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router.router)
app.include_router(feedback_router.router)
app.include_router(training_router.router)
app.include_router(explain_router.router)
app.include_router(ingest_router.router)

@app.get("/api/stats")
def get_stats(
    db: Session = Depends(get_db),
    time_from: Optional[datetime] = Query(None),
    time_to: Optional[datetime] = Query(None),
) -> dict:

    def _filter(query):
        if time_from:
            query = query.filter(AlertDB.created_at >= time_from)
        if time_to:
            query = query.filter(AlertDB.created_at <= time_to)
        return query

    try:
        # ✅ Faster queries
        total = db.query(AlertDB.id).count()

        by_severity = dict(
            _filter(
                db.query(AlertDB.severity, func.count(AlertDB.id))
            ).group_by(AlertDB.severity).all()
        )

        by_attack = dict(
            _filter(
                db.query(AlertDB.attack_type, func.count(AlertDB.id))
            ).group_by(AlertDB.attack_type).all()
        )

        top_ips = [
            {"ip": ip, "count": c}
            for ip, c in _filter(
                db.query(AlertDB.src_ip, func.count(AlertDB.id))
            )
            .group_by(AlertDB.src_ip)
            .order_by(func.count(AlertDB.id).desc())
            .limit(10)
            .all()
        ]

        # ✅ Load metrics safely
        metrics = {}
        metrics_path = "models/latest_metrics.json"

        if os.path.exists(metrics_path):
            try:
                with open(metrics_path) as f:
                    metrics = json.load(f)
            except Exception as e:
                print("⚠️ Metrics load error:", e)

        return {
            "total_alerts": total,
            "by_severity": by_severity,
            "by_attack_type": by_attack,
            "top_source_ips": top_ips,

            # ✅ ML metrics for dashboard
            "model_f1": metrics.get("model_f1"),
            "model_recall": metrics.get("model_recall"),
            "model_fnr": metrics.get("model_fnr"),
            "confusion_matrix": metrics.get("confusion_matrix"),
        }

    except Exception as e:
        print("❌ STATS ERROR:", e)
        return {
            "total_alerts": 0,
            "by_severity": {},
            "by_attack_type": {},
            "top_source_ips": [],
        }
@app.get("/test-splunk")
def test_splunk():
    alert = {
        "type": "manual_test",
        "severity": "high",
        "message": "Splunk integration test",
        "source": "fastapi"
    }
    success = send_alert_to_splunk(alert)
    return {"sent_to_splunk": success}

def _alert_db_to_response(alert_db: AlertDB) -> Alert:
    """Build Alert response with mitre_techniques parsed from JSON."""
    return Alert.from_db(alert_db)


@app.get("/health")
def health_check() -> dict:
    """Liveness probe."""
    return {"status": "ok"}


@app.post("/ingest/flow", response_model=Alert)
async def ingest_flow(
    flow: FlowIn,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
) -> Alert:
    """
    Ingest a flow record, run detection (ML or rule-based), store alert, broadcast on WebSocket.
    """
    from app.security.blocker import is_blocked
    try:
        if is_blocked(flow.src_ip):
            alert = Alert(
        id=0,
        created_at=datetime.now(),
        src_ip=flow.src_ip,
        dst_ip=flow.dst_ip,
        src_port=flow.src_port,
        dst_port=flow.dst_port,
        protocol=flow.protocol,
        attack_type="blocked",
        severity="high",
        score=1.0,
        confidence=1.0,
        uncertainty=0.0,
        summary="IP is blacklisted",
        mitre_techniques=[]
    )
            return alert
    

        valid, err = validate_flow_input(
        flow.src_ip,
        flow.dst_ip,
        flow.src_port,
        flow.dst_port,
        flow.protocol,
        flow.bytes_sent,
        flow.bytes_received,
        flow.packets_sent,
        flow.packets_received,
    )
        if not valid:
            raise HTTPException(status_code=400, detail=err)

        score, severity, attack_type, summary, mitre_techniques, confidence, uncertainty = score_flow(flow)
        from app.security.blocker import block_ip
        print("DEBUG:", attack_type, confidence)
        if attack_type != "benign" and confidence > 0.7:
            print("🚨 Blocking triggered!")
            background_tasks.add_task(block_ip, flow.src_ip)
        alert_data = AlertCreate(
        src_ip=flow.src_ip,
        dst_ip=flow.dst_ip,
        src_port=flow.src_port,
        dst_port=flow.dst_port,
        protocol=flow.protocol,
        attack_type=attack_type,
        severity=severity,
        score=score,
        confidence=confidence,
        uncertainty=uncertainty,
        summary=summary,
        mitre_techniques=mitre_techniques or [],
    )
        dump = alert_data.model_dump()
        dump["mitre_techniques"] = json.dumps(dump.get("mitre_techniques", []))

        alert_db = AlertDB(**dump)
        db.add(alert_db)
        db.commit()
        db.refresh(alert_db)

        push_recent(flow_to_features(
            src_ip=flow.src_ip, dst_ip=flow.dst_ip, src_port=flow.src_port, dst_port=flow.dst_port,
            protocol=flow.protocol, bytes_sent=flow.bytes_sent, bytes_received=flow.bytes_received,
            packets_sent=flow.packets_sent, packets_received=flow.packets_received,
        ))
        alert = _alert_db_to_response(alert_db)
        payload = {"type": "alert", "data": alert.model_dump()}
        background_tasks.add_task(manager.broadcast, payload)
        try:
            background_tasks.add_task(send_alert_to_splunk, alert.model_dump())
        except Exception as e:
            print("⚠️ Splunk error:", e)
        return alert
    except Exception as e:
        print("❌ ERROR:", e)
        raise HTTPException(status_code=500, detail=str(e))    

from fastapi import APIRouter
from app.security.blocker import get_blocked_ips
from app.routers.training_router import router as train_router

app.include_router(train_router)
@app.get("/blocked-ips")
async def blocked_ips():
    return {"blocked_ips": get_blocked_ips()}
@app.get("/api/alerts", response_model=List[Alert])
def list_alerts(
    db: Session = Depends(get_db),
    limit: int = Query(100, ge=1, le=1000),
    attack_type: Optional[str] = Query(None, description="Filter by attack type"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    time_from: Optional[datetime] = Query(None, description="Alerts after this time (ISO)"),
    time_to: Optional[datetime] = Query(None, description="Alerts before this time (ISO)"),
    search: Optional[str] = Query(None, description="Search in src_ip or dst_ip"),
    sort: str = Query("created_at", description="Sort field: created_at, severity, score"),
    dedupe: bool = Query(False, description="Apply deduplication"),
) -> List[Alert]:
    """
    List alerts with filters (attack type, severity, time range, IP search) and sorting.
    """
    query = db.query(AlertDB)
    if attack_type:
        query = query.filter(AlertDB.attack_type == attack_type)
    if severity:
        query = query.filter(AlertDB.severity == severity)
    if time_from:
        query = query.filter(AlertDB.created_at >= time_from)
    if time_to:
        query = query.filter(AlertDB.created_at <= time_to)
    if search:
        term = f"%{search}%"
        query = query.filter(
            or_(AlertDB.src_ip.like(term), AlertDB.dst_ip.like(term))
        )
    if sort == "severity":
        order = AlertDB.severity.desc()
    elif sort == "score":
        order = AlertDB.score.desc()
    else:
        order = AlertDB.created_at.desc()
    query = query.order_by(order).limit(50)
    results = query.all()
    out = [_alert_db_to_response(a) for a in results]
    if dedupe:
        raw = [a.model_dump() for a in out]
        raw = deduplicate_alerts(raw)
        # Rebuild Alert from dicts (they may have 'count' key)
        out = [Alert(**{k: v for k, v in r.items() if k != "count"}) for r in raw]
    return out


@app.get("/api/alerts/{alert_id}", response_model=Alert)
def get_alert(alert_id: int, db: Session = Depends(get_db)) -> Alert:
    """Get a single alert by ID."""
    alert = db.query(AlertDB).filter(AlertDB.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return _alert_db_to_response(alert)


@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket) -> None:
    """Real-time alert stream."""
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception:
        manager.disconnect(websocket)
