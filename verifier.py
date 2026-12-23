import re
import dns.resolver
import smtplib
import logging
from fastapi import FastAPI
from pydantic import BaseModel

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("alderix")

app = FastAPI(title="Alderix Email Verifier")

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

def check_mailbox(email, mx_records):
    for mx in mx_records:
        server = None
        try:
            server = smtplib.SMTP(timeout=8)
            server.connect(mx, 25)
            server.ehlo()
            server.mail("verify@example.com")
            code, response = server.rcpt(email)

            logger.info("SMTP check returned code %s", code)

            if code in (250, 251):
                return "accepted"
            if code in (550, 551, 553):
                return "rejected"

        except Exception as error:
            logger.warning(
                "SMTP check failed (%s): %s",
                type(error).__name__, error
            )
        finally:
            if server:
                try:
                    server.quit()
                except Exception:
                    pass

    return "unknown"

@app.post("/verify")
def verify(data: EmailRequest):
    email = data.email.strip().lower()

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
            "reason": "Disposable email"
        }

    try:
        answers = dns.resolver.resolve(domain, "MX")
        mx_records = [
            str(record.exchange).rstrip(".")
            for record in answers
        ]
    except Exception as error:
        logger.warning("MX lookup failed: %s", error)
        return {
            "email": email,
            "status": "invalid",
            "reason": "No working MX records"
        }

    role_based = local.split("+")[0] in ROLE_PREFIXES
    mailbox = check_mailbox(email, mx_records)

    if mailbox == "accepted":
        status = "accepted"
    elif mailbox == "rejected":
        status = "invalid"
    else:
        status = "unknown"

    return {
        "email": email,
        "status": status,
        "domain_valid": True,
        "mailbox_check": mailbox,
        "role_based": role_based,
        "mx_records": mx_records,
        "mailbox_verified": mailbox == "accepted"
    }

@app.get("/")
def home():
    return {
        "service": "Alderix Email Verifier",
        "status": "online"
    }
