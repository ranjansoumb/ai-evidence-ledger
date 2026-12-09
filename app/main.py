import hashlib, json, os, sqlite3, uuid
from datetime import datetime, timezone
from contextlib import contextmanager
from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel, Field
from typing import Literal

DB = os.getenv("EVIDENCE_DB", "evidence.db")
API_KEY = os.getenv("EVIDENCE_API_KEY", "dev-only-key")
app = FastAPI(title="AI Transaction Evidence Ledger", version="0.1.0")

@contextmanager
def db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()

def init_db():
    with db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, transaction_id TEXT NOT NULL, event_type TEXT NOT NULL, occurred_at TEXT NOT NULL, payload TEXT NOT NULL, prev_hash TEXT NOT NULL, event_hash TEXT NOT NULL)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_events_tx ON events(transaction_id)")
init_db()

class Transaction(BaseModel):
    transaction_id: str = Field(min_length=1, max_length=128)
    identity: str = Field(min_length=1, max_length=128)
    model: str
    model_version: str
    prompt_template_version: str
    retrieval_ids: list[str] = Field(default_factory=list, max_length=100)
    data_classification: Literal["public", "internal", "confidential", "restricted"]
    policy_decision: Literal["allow", "deny", "review"]
    safety_decision: Literal["pass", "block", "review"]
    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)
    evaluation_result: Literal["pass", "fail", "not_run"]
    incident_id: str | None = None

class Incident(BaseModel):
    incident_id: str
    reason: str = Field(min_length=1, max_length=500)

def authorize(key):
    import hmac
    if not hmac.compare_digest(key or "", API_KEY):
        raise HTTPException(401, "Unauthorized")

def append_event(tx, kind, payload):
    with db() as c:
        row = c.execute("SELECT event_hash FROM events ORDER BY rowid DESC LIMIT 1").fetchone()
        prev = row[0] if row else "GENESIS"
        eid, ts = str(uuid.uuid4()), datetime.now(timezone.utc).isoformat()
        canonical = json.dumps({"id":eid,"transaction_id":tx,"event_type":kind,"occurred_at":ts,"payload":payload,"prev_hash":prev}, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(canonical.encode()).hexdigest()
        c.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?)", (eid,tx,kind,ts,json.dumps(payload,sort_keys=True),prev,digest))
    return {"event_id":eid,"event_hash":digest}

def events(tx=None):
    with db() as c:
        rows = c.execute("SELECT * FROM events WHERE transaction_id=? ORDER BY rowid",(tx,)).fetchall() if tx else c.execute("SELECT * FROM events ORDER BY rowid").fetchall()
    return [{**dict(r),"payload":json.loads(r["payload"])} for r in rows]

@app.post("/transactions", status_code=201)
def create_transaction(item: Transaction, x_api_key: str | None = Header(default=None)):
    authorize(x_api_key)
    if any(e["event_type"] == "transaction.created" for e in events(item.transaction_id)):
        raise HTTPException(409, "Transaction already exists")
    result=append_event(item.transaction_id,"transaction.created",item.model_dump())
    return {"transaction_id":item.transaction_id,**result}

@app.post("/transactions/{transaction_id}/incidents", status_code=201)
def attach_incident(transaction_id: str, item: Incident, x_api_key: str | None = Header(default=None)):
    authorize(x_api_key)
    if not events(transaction_id):
        raise HTTPException(404,"Transaction not found")
    return append_event(transaction_id,"incident.linked",item.model_dump())

@app.get("/transactions/{transaction_id}")
def get_transaction(transaction_id: str, x_api_key: str | None = Header(default=None)):
    authorize(x_api_key)
    rows=events(transaction_id)
    if not rows: raise HTTPException(404,"Not found")
    return {"transaction_id":transaction_id,"events":rows}

@app.get("/graph/{transaction_id}")
def graph(transaction_id: str, x_api_key: str | None = Header(default=None)):
    authorize(x_api_key)
    rows=events(transaction_id)
    if not rows: raise HTTPException(404,"Not found")
    p=rows[0]["payload"]
    nodes=[{"id":"tx:"+transaction_id,"type":"transaction"}]
    edges=[]
    for typ,values in [("identity",[p["identity"]]),("model",[p["model"]+":"+p["model_version"]]),("prompt",[p["prompt_template_version"]]),("retrieval",p["retrieval_ids"]),("classification",[p["data_classification"]]),("policy",[p["policy_decision"]]),("safety",[p["safety_decision"]]),("evaluation",[p["evaluation_result"]])]:
        for value in values:
            nid=typ+":"+value
            nodes.append({"id":nid,"type":typ})
            edges.append({"source":"tx:"+transaction_id,"target":nid,"relationship":"HAS_"+typ.upper()})
    incident_ids=([p["incident_id"]] if p.get("incident_id") else [])+[r["payload"]["incident_id"] for r in rows[1:] if r["event_type"]=="incident.linked"]
    for inc in dict.fromkeys(incident_ids):
        nodes.append({"id":"incident:"+inc,"type":"incident"})
        edges.append({"source":"tx:"+transaction_id,"target":"incident:"+inc,"relationship":"HAS_INCIDENT"})
    return {"nodes":nodes,"edges":edges}

@app.get("/dashboard")
def dashboard(x_api_key: str | None = Header(default=None)):
    authorize(x_api_key)
    rows=events()
    transactions=[r["payload"] for r in rows if r["event_type"]=="transaction.created"]
    return {"transactions":len(transactions),"total_tokens":sum(p["input_tokens"]+p["output_tokens"] for p in transactions),"policy_denials":sum(p["policy_decision"]=="deny" for p in transactions),"safety_blocks":sum(p["safety_decision"]=="block" for p in transactions),"evaluation_failures":sum(p["evaluation_result"]=="fail" for p in transactions),"linked_incidents":sum(r["event_type"]=="incident.linked" for r in rows)+sum(bool(p.get("incident_id")) for p in transactions)}

@app.get("/audit/verify")
def verify(x_api_key: str | None = Header(default=None)):
    authorize(x_api_key)
    prev="GENESIS"
    for r in events():
        canonical=json.dumps({"id":r["id"],"transaction_id":r["transaction_id"],"event_type":r["event_type"],"occurred_at":r["occurred_at"],"payload":r["payload"],"prev_hash":r["prev_hash"]},sort_keys=True,separators=(",", ":"))
        if r["prev_hash"]!=prev or hashlib.sha256(canonical.encode()).hexdigest()!=r["event_hash"]:
            return {"valid":False,"failed_event":r["id"]}
        prev=r["event_hash"]
    return {"valid":True,"events_checked":len(events())}
