"""Static byte and string features shared by EMBER2024 training and PDF scans."""

import re

import numpy as np

from config import PDF_MAX_BYTES

PRINTABLE_RUN = re.compile(rb"[\x20-\x7f]{5,}")
KEYWORDS = {
    "/URI": re.compile(rb"/URI"),
    "/FlateDecode": re.compile(rb"/FlateDecode"),
    "/EmbeddedFile": re.compile(rb"/EmbeddedFile"),
    "javascript": re.compile(rb"javascript", re.IGNORECASE),
    "http://": re.compile(rb"http://", re.IGNORECASE),
    "https://": re.compile(rb"https://", re.IGNORECASE),
}
PDF_FEATURE_COLUMNS = (
    "file_size", "byte_entropy", "string_count", "mean_string_length", "printable_count", "string_entropy",
    *(f"byte_{index}" for index in range(256)),
    *(f"byte_entropy_bin_{index}" for index in range(256)),
    *(f"printable_{index}" for index in range(96)),
    *(f"strings_with_{key}" for key in KEYWORDS),
)


def histogram(values, width):
    counts = np.asarray(values, dtype=np.float32)
    if counts.shape != (width,) or not np.all(np.isfinite(counts)) or (counts < 0).any():
        raise ValueError(f"Expected {width} non-negative histogram counts.")
    return counts / (counts.sum() or 1)


def entropy(distribution):
    positive = distribution[distribution > 0]
    return float(-np.sum(positive * np.log2(positive)))


def vectorize_pdf_record(record):
    """Project an EMBER2024 raw feature row onto metrics available from local bytes."""
    strings = record["strings"]
    bytes_by_value = histogram(record["histogram"], 256)
    bytes_by_entropy = histogram(record["byteentropy"], 256)
    text_bytes = histogram(strings["printabledist"], 96)
    scalar = [record["general"]["size"], entropy(bytes_by_value), strings["numstrings"],
              strings["avlength"], strings["printables"], entropy(text_bytes)]
    counts = [strings["string_counts"].get(key, 0) for key in KEYWORDS]
    return np.concatenate((scalar, bytes_by_value, bytes_by_entropy, text_bytes, counts), dtype=np.float32)


def extract_pdf_features(data):
    """Extract the EMBER2024 PDF subset without opening or executing the document."""
    if not data or len(data) > PDF_MAX_BYTES:
        raise ValueError("PDF bytes must be nonempty and no larger than 25 MiB.")
    values = np.frombuffer(data, dtype=np.uint8)
    # EMBER2024 measures 2 KiB windows spaced 1 KiB apart over 16 byte-value bins.
    coarsened = values >> 4
    windows = np.zeros((16, 16), dtype=np.int64)
    for offset in range(0, max(1, len(coarsened) - 2047), 1024):
        counts = np.bincount(coarsened[offset:offset + 2048], minlength=16)
        row = min(15, int(entropy(counts.astype(np.float32) / 2048) * 4))
        windows[row] += counts

    runs = PRINTABLE_RUN.findall(data)
    printable = np.frombuffer(b"".join(runs), dtype=np.uint8)
    return vectorize_pdf_record({
        "general": {"size": len(data)},
        "histogram": np.bincount(values, minlength=256),
        "byteentropy": windows.ravel(),
        "strings": {
            "numstrings": len(runs),
            "avlength": len(printable) / len(runs) if runs else 0,
            "printables": len(printable),
            "printabledist": np.bincount(printable - 32, minlength=96),
            "string_counts": {key: sum(pattern.search(run) is not None for run in runs) for key, pattern in KEYWORDS.items()},
        },
    })
