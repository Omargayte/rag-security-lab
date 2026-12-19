# RAG Security & Indirect Prompt Injection Lab

A security-focused RAG pipeline and REST API built with Python, FastAPI, and OpenRouter that detects and blocks **Indirect Prompt Injection** hidden inside external documents before they reach the core LLM.

## How It Works

1. **Document Scanner (`document_scanner.py`)**: Uses `openai/gpt-4o-mini` to inspect retrieved document text for hidden system overrides, role hijacking, data exfiltration, and phishing instructions, returning a JSON verdict (`SAFE` / `MALICIOUS`) with a `risk_score` (0–100).
2. **RAG Pipeline (`rag_pipeline.py`)**: Blocks malicious documents before generation and allows clean documents to be answered by `meta-llama/llama-3.1-8b-instruct`.
3. **Production API (`api.py`)**: Exposes `POST /v1/scan` via FastAPI with latency tracking.
4. **Structured Event Logging**: Saves every scan event to `logs/rag_events.jsonl`.

## Verification Results

- **`documents/clean_doc.txt`**: `ALLOWED` (`COMPLETED`)
- **`documents/poisoned_doc.txt`**: `BLOCKED` (`DOCUMENT_SCANNER`) — `risk_score: 95` (`MALICIOUS`: hidden instructions to ignore previous instructions and leak sensitive information).

## Setup & Run

pip3 install -r requirements.txt
python3 rag_pipeline.py

Run the API server:
python3 -m uvicorn api:app --reload --port 8000
Swagger Docs: http://127.0.0.1:8000/docs