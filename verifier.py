
import re
import random
import string
import dns.resolver
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="Alderix Email Verification API")

DISPOSABLE = {
    "mailinator.com", "tempmail.com",
    "guerrillamail.com", "10minutemail.com"
}

ROLE_PREFIXES = {
    "info", "admin", "contact", "support",
    "sales", "office", "enquiries", "hello"
}

class EmailRequest(BaseModel):
    email: str

@app.post("/verify")
def verify(data: EmailRequest):
    email = data.email.strip().lower()

    if not re.fullmatch(
        r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9.-]+\.[a-z]{2,}",
        email
    ):
        return {"email": email, "status": "invalid",
                "reason": "Invalid email format"}

    local, domain = email.rsplit("@", 1)

    if domain in DISPOSABLE:
        return {"email": email, "status": "risky",
                "reason": "Disposable email"}

    try:
        answers = dns.resolver.resolve(domain, "MX")
        mx_records = [str(x.exchange).rstrip(".") for x in answers]
    except Exception:
        return {"email": email, "status": "invalid",
                "reason": "No working MX records"}

    role_based = local.split("+")[0] in ROLE_PREFIXES

    return {
        "email": email,
        "status": "unknown",
        "domain_valid": True,
        "mx_records": mx_records,
        "role_based": role_based,
        "mailbox_verified": False,
        "reason": "Mailbox verification not yet performed"
    }

@app.get("/")
def home():
    return {"service": "Alderix Email Verifier", "status": "online"}
