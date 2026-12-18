"""Presentation and input conventions for the Pakistani banking simulation."""
import re
from datetime import datetime, timedelta, timezone

PKT = timezone(timedelta(hours=5), "PKT")


def pakistan_now():
    # SQLite and existing session timestamps use naive local ISO strings.
    return datetime.now(PKT).replace(tzinfo=None)


def pkr(value, digits=2):
    if value is None:
        return "—"
    return f"PKR {value:,.{digits}f}"


def local_date(value):
    if not value:
        return "—"
    try:
        date = datetime.fromisoformat(str(value))
    except ValueError:
        return value
    if date.tzinfo:
        date = date.astimezone(PKT)
    pattern = "%d %b %Y" if len(str(value)) == 10 else "%d %b %Y, %I:%M %p PKT"
    return date.strftime(pattern)


def normalize_mobile(value):
    """Store local and international forms as the same domestic number."""
    compact = re.sub(r"[ -]", "", value.strip())
    match = re.fullmatch(r"(?:0|\+92)(3[0-9]{9})", compact)
    return "0" + match[1] if match else None


def display_mobile(value):
    number = normalize_mobile(value or "")
    if number is None:
        return value
    return f"+92 {number[1:4]} {number[4:]}"


def local_card(variant):
    # Keep earlier demo cards and requests readable without rewriting the database.
    return (variant or "").replace("RuPay", "PayPak", 1)
