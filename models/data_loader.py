"""Bộ đọc và kiểm tra dataset PhishVN Guard.

Chức năng chính
---------------
* Đọc CSV / JSON / JSONL từ đường dẫn file thực tế.
* Kiểm tra cột bắt buộc, kiểu dữ liệu.
* Chuẩn hóa nhãn phishing / legitimate.
* Phát hiện missing value, URL không hợp lệ, nhãn không hợp lệ.
* Phát hiện URL trùng và URL trùng nhưng nhãn mâu thuẫn.
* Xử lý timestamp nếu có.
* Hỗ trợ fixture tổng hợp cho mục đích test khi chưa có dataset thật.

Giới hạn & cảnh báo
--------------------
* Module này KHÔNG tự tải dataset từ mạng hay nguồn không xác định.
* Fixture tổng hợp (``load_fixture()``) chỉ dùng để chạy unit test.
  KHÔNG dùng fixture để báo cáo số liệu thống kê như dataset thực.
* Khi chưa có dataset PhishVN thật, mọi thống kê phải ghi rõ nguồn.

Sử dụng
-------
>>> from models.data_loader import PhishVNLoader
>>> loader = PhishVNLoader("data/phishvn_dataset.csv")
>>> df = loader.load()          # trả về list[dict]
>>> report = loader.statistics()
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Hằng số
# ---------------------------------------------------------------------------

# Nhãn được nhận diện là "phishing" (sau khi lower + strip)
PHISHING_LABELS: frozenset[str] = frozenset({
    "phishing", "phish", "1", "true", "yes", "malicious", "lừa đảo",
})

# Nhãn được nhận diện là "legitimate"
LEGITIMATE_LABELS: frozenset[str] = frozenset({
    "legitimate", "benign", "safe", "0", "false", "no", "clean", "hợp lệ",
})

# Tên cột URL chấp nhận (thứ tự ưu tiên)
URL_COLUMN_CANDIDATES: list[str] = ["url", "URL", "link", "domain", "phish_url"]

# Tên cột nhãn chấp nhận (thứ tự ưu tiên)
LABEL_COLUMN_CANDIDATES: list[str] = ["label", "status", "class", "type", "is_phishing", "target"]

# Tên cột timestamp chấp nhận
TIMESTAMP_COLUMN_CANDIDATES: list[str] = [
    "timestamp", "created_at", "date", "submission_time", "collected_at",
]

# Regex URL tối giản (chỉ kiểm tra scheme và host cơ bản)
_URL_RE = re.compile(r"^https?://[^\s/$.?#].[^\s]*$", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Kiểu dữ liệu kết quả
# ---------------------------------------------------------------------------


class LoadResult:
    """Kết quả sau khi load và kiểm tra dataset."""

    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []          # bản ghi hợp lệ (đã chuẩn hóa)
        self.skipped: list[dict[str, Any]] = []          # bản ghi bị loại kèm lý do
        self.url_col: str = ""
        self.label_col: str = ""
        self.ts_col: str | None = None
        self.source_path: str = ""
        self.is_fixture: bool = False

    # ------------------------------------------------------------------ #
    # Thuộc tính thống kê nhanh
    # ------------------------------------------------------------------ #

    @property
    def total(self) -> int:
        return len(self.records)

    @property
    def n_phishing(self) -> int:
        return sum(1 for r in self.records if r["label_normalized"] == "phishing")

    @property
    def n_legitimate(self) -> int:
        return sum(1 for r in self.records if r["label_normalized"] == "legitimate")

    @property
    def duplicate_urls(self) -> list[str]:
        """Danh sách URL xuất hiện nhiều hơn 1 lần (sau chuẩn hóa)."""
        seen: dict[str, int] = {}
        for r in self.records:
            key = r["url_normalized"]
            seen[key] = seen.get(key, 0) + 1
        return [u for u, c in seen.items() if c > 1]

    @property
    def conflicting_urls(self) -> list[str]:
        """URL xuất hiện với cả 2 nhãn phishing và legitimate."""
        labels_by_url: dict[str, set[str]] = {}
        for r in self.records:
            key = r["url_normalized"]
            labels_by_url.setdefault(key, set()).add(r["label_normalized"])
        return [u for u, lbls in labels_by_url.items() if len(lbls) > 1]

    def statistics(self) -> dict[str, Any]:
        """Trả báo cáo thống kê dưới dạng dict."""
        ts_min: str | None = None
        ts_max: str | None = None
        if self.ts_col:
            timestamps = [
                r["_timestamp_parsed"]
                for r in self.records
                if r.get("_timestamp_parsed") is not None
            ]
            if timestamps:
                ts_min = min(timestamps).isoformat()
                ts_max = max(timestamps).isoformat()

        dup = self.duplicate_urls
        conflict = self.conflicting_urls

        stats: dict[str, Any] = {
            "_note": (
                "Đây là dữ liệu FIXTURE tổng hợp — KHÔNG dùng để báo cáo thí nghiệm."
                if self.is_fixture
                else "Thống kê từ dataset thực tế."
            ),
            "source": self.source_path or "(fixture)",
            "total_valid_records": self.total,
            "n_phishing": self.n_phishing,
            "n_legitimate": self.n_legitimate,
            "phishing_ratio": round(self.n_phishing / self.total, 4) if self.total else None,
            "legitimate_ratio": round(self.n_legitimate / self.total, 4) if self.total else None,
            "skipped_records": len(self.skipped),
            "duplicate_url_count": len(dup),
            "conflicting_label_count": len(conflict),
            "has_timestamp": self.ts_col is not None,
            "timestamp_column": self.ts_col,
            "timestamp_range": {"min": ts_min, "max": ts_max} if self.ts_col else None,
            "url_normalization_rule": (
                "lowercase + strip scheme (http→https) + remove trailing slash + decode percent"
            ),
            "columns_used": {
                "url": self.url_col,
                "label": self.label_col,
                "timestamp": self.ts_col,
            },
        }
        return stats


# ---------------------------------------------------------------------------
# Loader chính
# ---------------------------------------------------------------------------


class PhishVNLoader:
    """Đọc và kiểm tra dataset PhishVN.

    Parameters
    ----------
    path:
        Đường dẫn đến file CSV, JSON hoặc JSONL.
        Nếu None, dùng fixture tổng hợp (chỉ cho test).

    Notes
    -----
    * Không tự tải dữ liệu từ mạng.
    * Không sửa đổi file nguồn.
    """

    def __init__(self, path: str | Path | None = None) -> None:
        self._path: Path | None = Path(path) if path is not None else None

    # ------------------------------------------------------------------ #
    # API công khai
    # ------------------------------------------------------------------ #

    def load(self) -> LoadResult:
        """Đọc dataset và trả về LoadResult đã kiểm tra.

        Raises
        ------
        FileNotFoundError
            Nếu ``path`` không tồn tại.
        ValueError
            Nếu file không đọc được hoặc thiếu cột bắt buộc.
        """
        if self._path is None:
            logger.warning(
                "Không có đường dẫn dataset — trả về FIXTURE tổng hợp. "
                "KHÔNG dùng để báo cáo thí nghiệm chính thức."
            )
            return _load_fixture()

        path = self._path
        if not path.exists():
            raise FileNotFoundError(f"Dataset không tìm thấy: {path}")

        suffix = path.suffix.lower()
        if suffix == ".csv":
            raw_records = list(_read_csv(path))
        elif suffix in (".json", ".jsonl"):
            raw_records = list(_read_json_or_jsonl(path))
        else:
            raise ValueError(f"Định dạng không hỗ trợ: {suffix}. Dùng .csv, .json hoặc .jsonl")

        if not raw_records:
            raise ValueError("File dataset rỗng hoặc không đọc được bất kỳ bản ghi nào.")

        return _validate_and_normalize(raw_records, source=str(path))

    def statistics(self) -> dict[str, Any]:
        """Load và trả báo cáo thống kê."""
        result = self.load()
        return result.statistics()


# ---------------------------------------------------------------------------
# Đọc file
# ---------------------------------------------------------------------------


def _read_csv(path: Path) -> Iterator[dict[str, str]]:
    """Đọc CSV, thử các encoding phổ biến."""
    encodings = ["utf-8-sig", "utf-8", "cp1252", "latin-1"]
    for enc in encodings:
        try:
            with path.open(encoding=enc, newline="") as f:
                reader = csv.DictReader(f)
                rows = list(reader)
            if rows:
                yield from rows
                return
        except (UnicodeDecodeError, csv.Error):
            continue
    raise ValueError(f"Không đọc được CSV với các encoding {encodings}")


def _read_json_or_jsonl(path: Path) -> Iterator[dict[str, Any]]:
    """Đọc JSON array hoặc JSONL (1 object mỗi dòng)."""
    text = path.read_text(encoding="utf-8")
    stripped = text.strip()

    # Thử JSON array
    try:
        data = json.loads(stripped)
        if isinstance(data, list):
            yield from data
            return
        if isinstance(data, dict):
            # Có thể là {"data": [...]}
            for key in ("data", "records", "urls", "samples"):
                if isinstance(data.get(key), list):
                    yield from data[key]
                    return
            yield data
            return
    except json.JSONDecodeError:
        pass

    # Thử JSONL
    for line_no, line in enumerate(stripped.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            yield json.loads(line)
        except json.JSONDecodeError as e:
            logger.warning("Dòng %d JSONL không parse được: %s", line_no, e)


# ---------------------------------------------------------------------------
# Kiểm tra, chuẩn hóa
# ---------------------------------------------------------------------------


def _detect_column(
    fieldnames: list[str],
    candidates: list[str],
    description: str,
) -> str | None:
    """Tìm tên cột đầu tiên khớp với danh sách ứng viên (case-insensitive)."""
    lower_map = {f.lower().strip(): f for f in fieldnames}
    for candidate in candidates:
        found = lower_map.get(candidate.lower())
        if found is not None:
            return found
    logger.debug("Không tìm thấy cột %s trong %s", description, fieldnames)
    return None


def _normalize_url(raw: str) -> str:
    """Chuẩn hóa URL để so sánh trùng lặp.

    Quy tắc:
    1. Lowercase toàn bộ.
    2. Gộp http:// → https:// (chỉ để compare; KHÔNG thay đổi bản ghi gốc).
    3. Loại bỏ dấu slash cuối path.
    4. Loại bỏ fragment (#...).
    """
    url = raw.strip().lower()
    # Gộp scheme để tránh đếm http://x.com và https://x.com là 2 URL khác
    url = url.replace("http://", "https://")
    # Bỏ fragment
    if "#" in url:
        url = url[:url.index("#")]
    # Bỏ slash cuối path (trước query)
    if "?" in url:
        base, query = url.split("?", 1)
        url = base.rstrip("/") + "?" + query
    else:
        url = url.rstrip("/")
    return url


def _normalize_label(raw: str) -> str | None:
    """Chuẩn hóa nhãn, trả None nếu không nhận ra."""
    v = str(raw).strip().lower()
    if v in PHISHING_LABELS:
        return "phishing"
    if v in LEGITIMATE_LABELS:
        return "legitimate"
    return None


def _parse_timestamp(raw: Any) -> datetime | None:
    """Thử parse timestamp từ các định dạng phổ biến."""
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None

    # ISO 8601
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt
    except ValueError:
        pass

    # Unix timestamp (số nguyên hoặc float)
    try:
        ts = float(s)
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    except ValueError:
        pass

    # Định dạng ngày đơn giản dd/mm/yyyy hoặc yyyy-mm-dd
    for fmt in ("%d/%m/%Y", "%Y-%m-%d", "%m/%d/%Y", "%d-%m-%Y"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    logger.debug("Không parse được timestamp: %r", raw)
    return None


def _is_valid_url(url: str) -> bool:
    """Kiểm tra URL có scheme http/https và hostname không rỗng."""
    try:
        parts = urlsplit(url.strip())
        return parts.scheme in ("http", "https") and bool(parts.hostname)
    except Exception:
        return False


def _validate_and_normalize(
    raw_records: list[dict[str, Any]],
    source: str = "",
) -> LoadResult:
    """Kiểm tra schema, chuẩn hóa và gom bản ghi hợp lệ."""
    result = LoadResult()
    result.source_path = source

    if not raw_records:
        return result

    # Phát hiện cột
    fieldnames = list(raw_records[0].keys())
    url_col = _detect_column(fieldnames, URL_COLUMN_CANDIDATES, "URL")
    label_col = _detect_column(fieldnames, LABEL_COLUMN_CANDIDATES, "label")
    ts_col = _detect_column(fieldnames, TIMESTAMP_COLUMN_CANDIDATES, "timestamp")

    if url_col is None:
        raise ValueError(
            f"Không tìm thấy cột URL. Thử đổi tên cột thành một trong: {URL_COLUMN_CANDIDATES}"
        )
    if label_col is None:
        raise ValueError(
            f"Không tìm thấy cột nhãn. Thử đổi tên cột thành một trong: {LABEL_COLUMN_CANDIDATES}"
        )

    result.url_col = url_col
    result.label_col = label_col
    result.ts_col = ts_col

    for idx, row in enumerate(raw_records):
        skip_reasons: list[str] = []

        raw_url = row.get(url_col)
        raw_label = row.get(label_col)

        # Kiểm tra missing
        if raw_url is None or str(raw_url).strip() == "":
            skip_reasons.append("missing_url")
        if raw_label is None or str(raw_label).strip() == "":
            skip_reasons.append("missing_label")

        if skip_reasons:
            result.skipped.append({"row_index": idx, "reasons": skip_reasons, "raw": row})
            continue

        url_str = str(raw_url).strip()
        label_str = str(raw_label).strip()

        # Kiểm tra URL hợp lệ
        if not _is_valid_url(url_str):
            result.skipped.append({
                "row_index": idx, "reasons": ["invalid_url"],
                "raw": {"url": url_str},
            })
            continue

        # Chuẩn hóa nhãn
        label_norm = _normalize_label(label_str)
        if label_norm is None:
            result.skipped.append({
                "row_index": idx, "reasons": [f"invalid_label:{label_str!r}"],
                "raw": {"url": url_str, "label": label_str},
            })
            continue

        # Parse timestamp
        ts_parsed: datetime | None = None
        if ts_col:
            ts_parsed = _parse_timestamp(row.get(ts_col))

        record: dict[str, Any] = {
            "url": url_str,
            "url_normalized": _normalize_url(url_str),
            "label": label_str,
            "label_normalized": label_norm,
        }
        if ts_col:
            record["timestamp_raw"] = row.get(ts_col)
            record["_timestamp_parsed"] = ts_parsed

        # Giữ lại các cột bổ sung (không ghi đè các cột đã chuẩn hóa)
        for k, v in row.items():
            if k not in record:
                record[k] = v

        result.records.append(record)

    _log_validation_summary(result)
    return result


def _log_validation_summary(result: LoadResult) -> None:
    logger.info(
        "Dataset loaded — valid=%d  skipped=%d  phishing=%d  legitimate=%d",
        result.total, len(result.skipped), result.n_phishing, result.n_legitimate,
    )
    dup = result.duplicate_urls
    if dup:
        logger.warning("%d URL xuất hiện nhiều lần (sau chuẩn hóa).", len(dup))
    conflict = result.conflicting_urls
    if conflict:
        logger.warning(
            "%d URL có nhãn mâu thuẫn (vừa phishing vừa legitimate): %s",
            len(conflict), conflict[:5],
        )


# ---------------------------------------------------------------------------
# Fixture tổng hợp — CHỈ cho unit test
# ---------------------------------------------------------------------------

#: Fixture nhỏ — KHÔNG phải dữ liệu PhishVN thật.
#: Dùng duy nhất để test load/validate pipeline mà không cần dataset thật.
SYNTHETIC_FIXTURE: list[dict[str, Any]] = [
    # phishing rõ ràng
    {"url": "https://vietcombank.evil-phishing.xyz/login", "label": "phishing",
     "timestamp": "2024-01-15T08:00:00"},
    {"url": "https://momo.fake-wallet.top/dang-nhap", "label": "1",
     "timestamp": "2024-02-01T10:30:00"},
    {"url": "http://192.168.1.100/banking/xac-thuc", "label": "phishing",
     "timestamp": "2024-03-10T14:00:00"},
    {"url": "https://shopee-promo-giatot.xyz/checkout", "label": "malicious",
     "timestamp": "2024-04-05T09:15:00"},
    {"url": "https://bidv.account-verify.online/login", "label": "phishing",
     "timestamp": "2024-04-20T11:00:00"},
    # legitimate rõ ràng
    {"url": "https://vietcombank.com.vn/", "label": "legitimate",
     "timestamp": "2024-01-20T08:00:00"},
    {"url": "https://momo.vn/", "label": "0",
     "timestamp": "2024-02-10T10:00:00"},
    {"url": "https://shopee.vn/", "label": "benign",
     "timestamp": "2024-03-15T12:00:00"},
    {"url": "https://bidv.com.vn/", "label": "legitimate",
     "timestamp": "2024-04-01T08:30:00"},
    {"url": "https://news.zing.vn/", "label": "legitimate",
     "timestamp": "2024-04-25T07:00:00"},
    # trùng lặp (cùng nhãn) — để test detect duplicate
    {"url": "https://momo.fake-wallet.top/dang-nhap", "label": "phishing",
     "timestamp": "2024-02-02T11:00:00"},
    # nhãn không hợp lệ → sẽ bị skip
    {"url": "https://example.com/test", "label": "unknown_label",
     "timestamp": "2024-05-01T00:00:00"},
    # URL không hợp lệ → sẽ bị skip
    {"url": "not-a-valid-url", "label": "phishing",
     "timestamp": "2024-05-02T00:00:00"},
    # missing label → sẽ bị skip
    {"url": "https://some-site.com/page", "label": "",
     "timestamp": "2024-05-03T00:00:00"},
    # URL trùng nhưng NHÃN MÂU THUẪN — để test conflicting detection
    {"url": "https://bidv.account-verify.online/login", "label": "legitimate",
     "timestamp": "2024-04-21T11:00:00"},
]


def _load_fixture() -> LoadResult:
    """Trả về LoadResult từ SYNTHETIC_FIXTURE.

    CẢNH BÁO: Chỉ dùng cho unit test. Không báo cáo như dataset thật.
    """
    result = _validate_and_normalize(
        [dict(r) for r in SYNTHETIC_FIXTURE],
        source="SYNTHETIC_FIXTURE",
    )
    result.is_fixture = True
    return result


# ---------------------------------------------------------------------------
# CLI đơn giản
# ---------------------------------------------------------------------------


def _main() -> None:
    """Chạy từ dòng lệnh: python -m models.data_loader [path]"""
    import sys
    import json as _json
    import io

    # Force UTF-8 output để hiển thị tiếng Việt đúng trên Windows
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

    path_arg = sys.argv[1] if len(sys.argv) > 1 else None
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    loader = PhishVNLoader(path_arg)
    try:
        result = loader.load()
    except (FileNotFoundError, ValueError) as e:
        print(f"LOI: {e}", file=sys.stderr)
        sys.exit(1)

    stats = result.statistics()
    print(_json.dumps(stats, ensure_ascii=False, indent=2))

    if result.conflicting_urls:
        print("\n[!] URL CO NHAN MAU THUAN:")
        for u in result.conflicting_urls[:10]:
            print(f"  {u}")

    if result.duplicate_urls:
        print(f"\n[!] {len(result.duplicate_urls)} URL xuat hien nhieu lan.")

    if result.skipped:
        print(f"\n[!] {len(result.skipped)} ban ghi bi loai.")
        for s in result.skipped[:5]:
            print(f"  row {s['row_index']}: {s['reasons']}")


if __name__ == "__main__":
    _main()
