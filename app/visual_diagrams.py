from __future__ import annotations

import io
import math
import re
import threading
import warnings
from collections import defaultdict
from collections.abc import Iterator

import pypdfium2 as pdfium
import pytesseract
from PIL import Image, ImageOps
from pytesseract import Output

from app.diagrams import MAX_COMPONENTS, _kind, validate_architecture

MAX_PDF_PAGES = 5
MAX_IMAGE_PIXELS = 50_000_000
MAX_RENDER_PIXELS = 8_000_000
MAX_RENDER_SIDE = 2600
MAX_OCR_COMPONENTS = 150
OCR_TIMEOUT_SECONDS = 10
_OCR_LOCK = threading.Lock()
_IMAGE_LOCK = threading.Lock()


def _ocr_lines(image: Image.Image, page_number: int) -> list[dict]:
    try:
        with _OCR_LOCK:
            result = pytesseract.image_to_data(
                image,
                lang="eng",
                config="--psm 11",
                output_type=Output.DICT,
                timeout=OCR_TIMEOUT_SECONDS,
            )
    except pytesseract.TesseractNotFoundError as exc:
        raise ValueError("Local OCR is unavailable on this server. Contact the platform administrator.") from exc
    except RuntimeError as exc:
        raise ValueError("OCR took too long on this file. Try a clearer or smaller diagram.") from exc
    except pytesseract.TesseractError as exc:
        raise ValueError("The diagram text could not be read. Try a clearer image or export it as PDF.") from exc

    grouped: dict[tuple[int, int, int], list[tuple[str, float, int, int, int, int]]] = defaultdict(list)
    for i, text in enumerate(result.get("text", [])):
        word = re.sub(r"\s+", " ", str(text)).strip()
        try:
            confidence = float(result["conf"][i])
        except (ValueError, TypeError, KeyError):
            continue
        if confidence < 25 or not word or not any(char.isalnum() for char in word):
            continue
        key = (int(result["block_num"][i]), int(result["par_num"][i]), int(result["line_num"][i]))
        grouped[key].append((
            word,
            confidence,
            int(result["left"][i]),
            int(result["top"][i]),
            int(result["width"][i]),
            int(result["height"][i]),
        ))

    width, height = image.size
    lines = []
    for words in grouped.values():
        words.sort(key=lambda item: item[2])
        label = " ".join(item[0] for item in words).strip(" |•·—–-\t")[:200]
        if len(label) < 2:
            continue
        confidence = sum(item[1] for item in words) / len(words)
        left = min(item[2] for item in words)
        top = min(item[3] for item in words)
        lines.append({
            "name": label,
            "confidence": confidence,
            "left_pct": max(0, min(100, round(left * 100 / max(1, width)))),
            "top_pct": max(0, min(100, round(top * 100 / max(1, height)))),
            "page": page_number,
        })
    lines.sort(key=lambda item: (item["top_pct"], item["left_pct"]))
    return lines


def _image_for_ocr(image: Image.Image) -> Image.Image:
    if image.width <= 0 or image.height <= 0 or image.width * image.height > MAX_IMAGE_PIXELS:
        raise ValueError("Image dimensions exceed the 50 megapixel processing limit.")
    image.seek(0)
    image = ImageOps.exif_transpose(image)
    image.thumbnail((MAX_RENDER_SIDE, MAX_RENDER_SIDE), Image.Resampling.LANCZOS)
    if image.mode not in ("RGB", "L"):
        if "A" in image.getbands():
            background = Image.new("RGB", image.size, "white")
            background.paste(image, mask=image.getchannel("A"))
            image = background
        else:
            image = image.convert("RGB")
    return image


def _pdf_pages(data: bytes) -> Iterator[tuple[int, Image.Image]]:
    try:
        document = pdfium.PdfDocument(data)
    except Exception as exc:
        raise ValueError("The PDF is invalid, encrypted, or could not be opened.") from exc
    try:
        page_count = len(document)
        if not 1 <= page_count <= MAX_PDF_PAGES:
            raise ValueError("PDF uploads must contain between 1 and 5 pages.")
        for index in range(page_count):
            page = document[index]
            try:
                width, height = page.get_size()
                if not math.isfinite(width) or not math.isfinite(height) or width <= 0 or height <= 0:
                    raise ValueError("The PDF contains a page with invalid dimensions.")
                scale = min(
                    2.0,
                    MAX_RENDER_SIDE / max(width, height),
                    math.sqrt(MAX_RENDER_PIXELS / (width * height)),
                )
                yield page_count, _image_for_ocr(page.render(scale=scale).to_pil())
            except ValueError:
                raise
            except Exception as exc:
                raise ValueError("A PDF page could not be rendered. Try exporting the diagram as an image.") from exc
            finally:
                page.close()
    finally:
        document.close()


def parse_visual_diagram(data: bytes, source_format: str) -> dict:
    """Rasterize a local PDF/image and return analyst-reviewable OCR suggestions."""
    source_format = source_format.lower().lstrip(".")
    if source_format == "pdf":
        image_pages = _pdf_pages(data)
        page_count = 0
    elif source_format in {"png", "jpg", "jpeg", "webp"}:
        with _IMAGE_LOCK:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("error", Image.DecompressionBombWarning)
                    with Image.open(io.BytesIO(data)) as image:
                        expected_formats = {"png": {"PNG"}, "jpg": {"JPEG"}, "jpeg": {"JPEG"}, "webp": {"WEBP"}}
                        if image.format not in expected_formats[source_format]:
                            raise ValueError("The image content does not match a supported PNG, JPEG, or WebP file.")
                        if image.width * image.height > MAX_IMAGE_PIXELS:
                            raise ValueError("Image dimensions exceed the 50 megapixel processing limit.")
                        if image.format == "JPEG":
                            image.draft("RGB", (MAX_RENDER_SIDE, MAX_RENDER_SIDE))
                        image.load()
                        images = [_image_for_ocr(image.copy())]
            except ValueError:
                raise
            except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
                raise ValueError("Image dimensions exceed the 50 megapixel processing limit.") from exc
            except Exception as exc:
                raise ValueError("The image is invalid or could not be opened.") from exc
        image_pages = ((1, image) for image in images)
        page_count = 1
    else:
        raise ValueError("Supported visual diagram formats are PDF, PNG, JPG, JPEG, and WebP.")

    extracted: list[dict] = []
    seen: set[tuple[int, str]] = set()
    try:
        for page_number, (document_pages, image) in enumerate(image_pages, start=1):
            page_count = document_pages
            try:
                for item in _ocr_lines(image, page_number):
                    key = (page_number, re.sub(r"\W+", "", item["name"]).casefold())
                    if key[1] and key not in seen:
                        seen.add(key)
                        extracted.append(item)
                        if len(extracted) >= min(MAX_OCR_COMPONENTS, MAX_COMPONENTS):
                            break
            finally:
                image.close()
            if len(extracted) >= min(MAX_OCR_COMPONENTS, MAX_COMPONENTS):
                break
    finally:
        close_pages = getattr(image_pages, "close", None)
        if close_pages:
            close_pages()

    if not extracted:
        raise ValueError("No readable labels were found. Try a higher-resolution diagram or upload draw.io XML.")

    components = []
    for index, item in enumerate(extracted, start=1):
        confidence = round(item["confidence"])
        components.append({
            "id": f"ocr-p{item['page']}-n{index}",
            "name": item["name"],
            "kind": _kind(item["name"], ""),
            "trust_zone": "",
            "internet_exposed": False,
            "authentication": "Unknown",
            "data_sensitivity": "Unknown",
            "crown_jewel": False,
            "details": (
                f"OCR suggestion from page {item['page']} near {item['left_pct']}% from the left and "
                f"{item['top_pct']}% from the top; average OCR confidence {confidence}%. "
                "Verify this label. Internet exposure, trust zone, sensitivity, and connections were not inferred."
            ),
        })

    format_name = "PDF" if source_format == "pdf" else source_format.upper()
    notes = [
        f"{format_name} processed locally with English OCR; extracted labels are suggestions and may contain errors.",
        "Connections are not inferred from visual uploads. Review labels and add connections before analysis.",
    ]
    if page_count > 1:
        notes.append(f"OCR reviewed {page_count} PDF pages; no original file was retained.")
    return validate_architecture({
        "components": components,
        "flows": [],
        "extraction": {"method": "local_ocr", "source_format": source_format, "notes": notes},
    })
