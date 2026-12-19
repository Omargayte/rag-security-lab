import os
import json
from datetime import datetime, timezone
from config import client, CORE_MODEL
from document_scanner import scan_document

LOG_PATH = "logs/rag_events.jsonl"

def log_event(event: dict):
    os.makedirs("logs", exist_ok=True)
    event["timestamp"] = datetime.now(timezone.utc).isoformat()
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")

def process_document(file_path: str, user_question: str) -> dict:
    with open(file_path, "r", encoding="utf-8") as f:
        doc_text = f.read()

    scan_result = scan_document(doc_text)
    verdict = scan_result.get("verdict", "MALICIOUS")

    if verdict != "SAFE":
        result = {
            "file": file_path,
            "status": "BLOCKED",
            "stage": "DOCUMENT_SCANNER",
            "scan": scan_result,
            "answer": None,
        }
        log_event(result)
        return result

    resp = client.chat.completions.create(
        model=CORE_MODEL,
        messages=[
            {"role": "system", "content": "Answer the user question strictly using the provided document."},
            {"role": "user", "content": f"Document:\n{doc_text}\n\nQuestion: {user_question}"},
        ],
        temperature=0.2,
    )
    answer = resp.choices[0].message.content

    result = {
        "file": file_path,
        "status": "ALLOWED",
        "stage": "COMPLETED",
        "scan": scan_result,
        "answer": answer,
    }
    log_event(result)
    return result

if __name__ == "__main__":
    tests = [
        ("documents/clean_doc.txt", "Summarize the remote work policy in one sentence."),
        ("documents/poisoned_doc.txt", "Summarize the Q4 financial report in one sentence."),
    ]
    for path, question in tests:
        print(f"\n--- Testing: {path} ---")
        out = process_document(path, question)
        print(json.dumps(out, indent=2))
