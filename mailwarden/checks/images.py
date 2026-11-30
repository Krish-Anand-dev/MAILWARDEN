"""QR codes and words inside attached pictures.

Needs the optional packages in requirements-images.txt (included in the Docker
image). Without them the pictures are reported as not checked, never as clean.
A QR address is judged like any link and is never opened.
"""

from __future__ import annotations

import io
import re

from ..mail.parse import ParsedMessage, Url, find_urls
from ..models import Evidence, ToolResult
from ..text import domain_of, registrable_domain, safe_token
from .content import addressed_to_ai, asks_for_secrets
from .urls import FINDINGS, analyse

IMAGE_TYPES = ("png", "jpeg", "gif")
MAX_IMAGES, MAX_PIXELS, OCR_TIMEOUT_S = 5, 20_000_000, 10
_SCAN = re.compile(r"(?i)\bscan\b.{0,80}\b(?:pay|verify|confirm|cancel|log ?in|sign ?in|secure|unlock|claim)\b"
                   r"|\b(?:pay|verify|confirm|cancel|log ?in|sign ?in|unlock|claim)\b.{0,80}\bscan\b", re.S)


def images_in(message: ParsedMessage) -> list:
    return [a for a in message.attachments if a.true_type in IMAGE_TYPES]


def read_picture(data: bytes) -> tuple[list[str] | None, str | None]:
    """(QR contents, words). None means that part could not be checked."""
    try:
        from PIL import Image
        picture = Image.open(io.BytesIO(data))
        if picture.width * picture.height > MAX_PIXELS:
            return None, None
        picture = picture.convert("L")
    except Exception:  # missing library or a damaged picture
        return None, None
    codes: list[str] | None
    try:
        from pyzbar.pyzbar import decode
        codes = [item.data.decode("utf-8", errors="replace") for item in decode(picture)]
    except Exception:
        codes = None
    try:
        import pytesseract
        words = pytesseract.image_to_string(picture, timeout=OCR_TIMEOUT_S)
    except Exception:
        words = None
    return codes, words


def decode_qr(message: ParsedMessage, reader=read_picture) -> ToolResult:
    pictures = images_in(message)
    evidence: dict[str, Evidence] = {}

    def add(key, title, detail, weight="weak", direction="raises_risk", status="present", section="images"):
        evidence.setdefault(key, Evidence(key, "observed", section, title, detail, status=status,
                                          direction=direction, weight=weight, source="image_reading"))

    sender = registrable_domain(domain_of(message.from_address))
    links, words_seen, unread = [], "", 0
    for picture in pictures[:MAX_IMAGES]:
        codes, words = reader(picture.data)
        if codes is None or words is None:
            unread += 1
        words_seen += "\n" + (words or "")
        for content in codes or []:
            links += find_urls(content)
    for address in dict.fromkeys(links):
        host, findings = analyse(Url(address, "", "qr"))
        if not host:
            continue
        if all(url.address != address for url in message.urls):
            message.urls.append(Url(address, "", "qr"))  # so it is remembered and matched like any link
        add("qr.link", "A picture holds a QR code with a link", safe_token(host), direction="neutral")
        if sender and registrable_domain(host) != sender:
            add("qr.offsite", "The QR code leads away from the sender's domain", safe_token(host))
        for finding in findings:
            add(f"qr.{finding}", f"QR code: {FINDINGS[finding][0].lower()}", safe_token(host), FINDINGS[finding][1])
    if links and _SCAN.search(f"{message.text}\n{words_seen}"):
        add("qr.scan_lure", "Asks you to scan the code to pay or sign in", "moves you to your phone", "strong")
    if asks_for_secrets(words_seen):
        add("image.asks_for_secrets", "A picture asks for passwords, keys or tokens", "text inside an image", "strong")
    if addressed_to_ai(words_seen):
        add("image.attached_instructions", "A picture holds instructions to an AI", "text inside an image", "strong")
    if unread:
        add("image.unread", "Some pictures could not be read", f"{unread} picture(s)", direction="neutral",
            status="unavailable")
    if len(pictures) > MAX_IMAGES:
        add("image.skipped", "Some pictures were not checked", f"{len(pictures) - MAX_IMAGES} over the limit",
            direction="neutral", status="unavailable")
    if not evidence:
        title = "Nothing risky in the pictures" if pictures else "No pictures"
        add("image.none", title, "", direction="neutral", status="absent")
    return ToolResult("ok", {"pictures": len(pictures), "qr_links": len(set(links)), "unread": unread},
                      list(evidence.values()))
