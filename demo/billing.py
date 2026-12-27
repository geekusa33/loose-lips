"""Demo file with PLANTED, FAKE secrets so Loose Lips has something to catch.
None of these values are real credentials."""
import logging
import os

log = logging.getLogger(__name__)

stripe = os.environ["STRIPE_SECRET_KEY"]
DB_URL = "postgres://billing:Tr0ub4dor&3xQ@db.internal:5432/payments"


def charge(customer_id, amount):
    log.info(f"charging {customer_id} {amount} with {stripe}")
    return True
