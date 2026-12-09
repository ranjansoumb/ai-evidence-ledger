import os, tempfile
from fastapi.testclient import TestClient
with tempfile.TemporaryDirectory() as d:
    os.environ["EVIDENCE_DB"] = d + "/test.db"
    from app.main import app
    client=TestClient(app)
    headers={"x-api-key":"dev-only-key"}
    sample={"transaction_id":"tx-001","identity":"user-123","model":"demo-model","model_version":"v1","prompt_template_version":"p2","retrieval_ids":["doc-7"],"data_classification":"internal","policy_decision":"allow","safety_decision":"pass","input_tokens":100,"output_tokens":30,"evaluation_result":"pass"}
    def test_flow():
        assert client.post("/transactions",json=sample).status_code==401
        assert client.post("/transactions",json=sample,headers=headers).status_code==201
        assert client.post("/transactions",json=sample,headers=headers).status_code==409
        assert client.post("/transactions/tx-001/incidents",json={"incident_id":"INC-1","reason":"Test"},headers=headers).status_code==201
        assert client.get("/graph/tx-001",headers=headers).json()["edges"]
        assert client.get("/dashboard",headers=headers).json()["total_tokens"]==130
        assert client.get("/audit/verify",headers=headers).json()["valid"] is True
