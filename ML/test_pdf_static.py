import math
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression

from config import PDF_FEATURE_SCHEMA_VERSION
from pdf_features import PDF_FEATURE_COLUMNS, extract_pdf_features, vectorize_pdf_record
from static_predict import predict


class PdfStaticTests(unittest.TestCase):
    def test_pdf_bytes_match_the_raw_feature_projection(self):
        printable = b"%PDF-1.4/URI /URI /EmbeddedFileJavaScript"
        data = b"%PDF-1.4\n/URI /URI /EmbeddedFile\x00JavaScript\nabc\n"
        coarse = Counter(value // 16 for value in data)
        entropy_bin = int(-4 * sum((count / 2048) * math.log2(count / 2048) for count in coarse.values()))
        entropy_counts = [0] * 256
        for value, count in coarse.items():
            entropy_counts[entropy_bin * 16 + value] = count
        raw = {
            "general": {"size": len(data)},
            "histogram": [data.count(bytes((value,))) for value in range(256)],
            "byteentropy": entropy_counts,
            "strings": {
                "numstrings": 3, "avlength": len(printable) / 3, "printables": len(printable),
                "printabledist": [printable.count(bytes((value,))) for value in range(32, 128)],
                "string_counts": {"/URI": 1, "/EmbeddedFile": 1, "javascript": 1},
            },
        }
        np.testing.assert_array_equal(extract_pdf_features(data), vectorize_pdf_record(raw))

    def test_detected_pdf_uses_its_own_model_and_threshold(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            pdf = root / "upload.bin"
            pdf.write_bytes(b"%PDF-1.4\nOrdinary test text\n%%EOF\n")
            model = LogisticRegression().fit(np.zeros((2, len(PDF_FEATURE_COLUMNS))), [0, 1])
            model.sentinel_static_feature_schema_ = {
                "version": PDF_FEATURE_SCHEMA_VERSION, "columns": list(PDF_FEATURE_COLUMNS), "modality": "pdf",
            }
            model.sentinel_threshold_ = .75
            path = root / "pdf.joblib"
            joblib.dump(model, path)
            payload = {"file_type": {"format": "pdf"}, "content_analysis": {}, "sample_path": str(pdf)}
            result = predict(payload, content_model_path="unused-office.joblib", pdf_model_path=str(path))
            self.assertEqual(result["modality"], "pdf")
            self.assertEqual(result["evidence_source"], "pdf_bytes")
            self.assertEqual(result["risk_score"], .5)
            self.assertFalse(result["malicious"])
            missing = predict(payload, content_model_path=str(path), pdf_model_path=str(root / "missing.joblib"))
            self.assertEqual(missing["reason"], "model_not_configured")
            self.assertEqual(missing["modality"], "pdf")
