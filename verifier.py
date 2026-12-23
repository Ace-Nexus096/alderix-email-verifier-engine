
import re
from typing import List
from fastapi import FastAPI
from pydantic import BaseModel
import dns.resolver

app = FastAPI(title="Alderix Email Verifier")

MAX_BULK_SIZE = 1000

DISPOSABLE = {
    "mailinator.com",
    "tempmail.com",
    "guerrillamail.com",
    "10minutemail.com"
}

ROLE_PREFIXES = {
    "info", "admin", "contact", "support",
    "sales", "office", "enquiries", "hello"
}

class EmailRequest(BaseModel):
    email: str

class BulkRequest(BaseModel):
    emails: List[str]

def verify_email(email):
    email = email.strip().lower()

    if not re.fullmatch(
        r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9.-]+\.[a-z]{2,}",
        email
    ):
        return {
            "email": email,
            "status": "invalid",
            "reason": "Invalid email format"
        }

    local, domain = email.rsplit("@", 1)

    if domain in DISPOSABLE:
        return {
            "email": email,
            "status": "risky",
            "reason": "Disposable email domain"
        }

    try:
        dns.resolver.resolve(domain, "MX", lifetime=5)
    except Exception:
        return {
            "email": email,
            "status": "invalid",
            "reason": "No working MX records"
        }

    if local.split("+")[0] in ROLE_PREFIXES:
        return {
            "email": email,
            "status": "risky",
            "reason": "Generic or role-based inbox"
        }

    return {
        "email": email,
        "status": "unknown",
        "reason": "Format and domain passed; mailbox existence not confirmed"
    }

@app.post("/verify")
def verify(data: EmailRequest):
    return verify_email(data.email)

@app.post("/verify-bulk")
def verify_bulk(data: BulkRequest):
    if len(data.emails) > MAX_BULK_SIZE:
        return {
            "error": f"Maximum {MAX_BULK_SIZE} emails per request"
        }

    results = [verify_email(email) for email in data.emails]

    return {
        "total": len(results),
        "unknown": sum(r["status"] == "unknown" for r in results),
        "risky": sum(r["status"] == "risky" for r in results),
        "invalid": sum(r["status"] == "invalid" for r in results),
        "results": results
    }

@app.get("/")
def home():
    return {
        "service": "Alderix Email Verifier",
        "status": "online"
    }
