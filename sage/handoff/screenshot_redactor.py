"""Optional OCR-assisted masking for browser proof screenshots."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import re
from typing import Any


_SENSITIVE_TEXT = re.compile(
    r"(?:[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}|"
    r"(?:flag|dh|dreamhack)\{[^}]+\}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|"
    r"(?:api[_-]?key|token|secret|password)[:=]\S+|"
    r"\b(?:\d[ -]*?){13,19}\b)",
    re.IGNORECASE,
)


def sensitive_ocr_boxes(data: dict[str, list[Any]]) -> list[tuple[int, int, int, int]]:
    boxes: list[tuple[int, int, int, int]] = []
    texts = data.get("text", []) or []
    for index, raw in enumerate(texts):
        text = str(raw or "").strip()
        if not text or not _SENSITIVE_TEXT.search(text):
            continue
        try:
            left = int(data.get("left", [])[index])
            top = int(data.get("top", [])[index])
            width = int(data.get("width", [])[index])
            height = int(data.get("height", [])[index])
        except (IndexError, TypeError, ValueError):
            continue
        boxes.append((max(0, left - 3), max(0, top - 3), max(1, width + 6), max(1, height + 6)))
    return boxes


def redact_screenshot(source: str | Path, destination: str | Path) -> dict[str, Any]:
    if importlib.util.find_spec("PIL") is None or importlib.util.find_spec("pytesseract") is None:
        return {"status": "unavailable", "masked_regions": 0, "reason": "Pillow/pytesseract is not installed"}
    try:
        from PIL import Image, ImageDraw
        import pytesseract

        image = Image.open(source).convert("RGB")
        data = pytesseract.image_to_data(image, output_type=pytesseract.Output.DICT)
        boxes = sensitive_ocr_boxes(data)
        if not boxes:
            return {"status": "clean", "masked_regions": 0}
        draw = ImageDraw.Draw(image)
        for left, top, width, height in boxes:
            draw.rectangle((left, top, left + width, top + height), fill="black")
        target = Path(destination)
        target.parent.mkdir(parents=True, exist_ok=True)
        image.save(target, format="PNG")
        return {"status": "redacted", "masked_regions": len(boxes), "path": str(target)}
    except Exception as exc:  # optional dependency and OCR binary failures are non-fatal
        return {"status": "unavailable", "masked_regions": 0, "reason": f"{type(exc).__name__}: {exc}"[:300]}
