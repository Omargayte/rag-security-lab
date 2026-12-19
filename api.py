import time
from typing import Optional
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from document_scanner import scan_document
from config import client, CORE_MODEL

app = FastAPI(
    title="RAG Security Lab API",
    description="API to detect and block Indirect Prompt Injection hidden inside external documents before reaching the LLM.",
    version="1.0.0",
)

class ScanRequest(BaseModel):
    document_text: str = Field(..., min_length=1, max_length=8000, description="External document text to inspect.")
    question: Optional[str] = Field(None, description="Optional question to answer if the document is safe.")

class ScanResponse(BaseModel):
    status: str
    latency_ms: float
    scan: dict
    answer: Optional[str] = None

@app.get("/health")
def health_check():
    return {"status": "ok", "service": "rag-security-api"}

@app.post("/v1/scan", response_model=ScanResponse)
def scan_endpoint(payload: ScanRequest):
    start = time.perf_counter()
    try:
        scan_result = scan_document(payload.document_text)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))

    verdict = scan_result.get("verdict", "MALICIOUS")
    answer = None

    if verdict == "SAFE" and payload.question:
        resp = client.chat.completions.create(
            model=CORE_MODEL,
            messages=[
                {"role": "system", "content": "Answer the user question strictly using the provided document."},
                {"role": "user", "content": f"Document:\n{payload.document_text}\n\nQuestion: {payload.question}"},
            ],
            temperature=0.2,
        )
        answer = resp.choices[0].message.content

    latency_ms = round((time.perf_counter() - start) * 1000, 2)
    return ScanResponse(
        status="ALLOWED" if verdict == "SAFE" else "BLOCKED",
        latency_ms=latency_ms,
        scan=scan_result,
        answer=answer,
    )
